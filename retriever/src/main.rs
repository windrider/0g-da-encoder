//! Retriever Service
//! 
//! This service retrieves encoded data from DA Nodes and recovers the original blob.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use anyhow::{anyhow, Result};
use ark_serialize::CanonicalDeserialize;
use clap::Parser;
use tonic::{transport::{Server, Channel}, Request, Response, Status};
use tracing::{info, error, warn};
use tracing_subscriber::EnvFilter;

use zg_encoder::constants::{BLOB_ROW_N, BLOB_ROW_ENCODED};

// Generated protobuf code
pub mod retriever {
    tonic::include_proto!("retriever");
}

pub mod signer {
    tonic::include_proto!("signer");
}

use retriever::retriever_server::{Retriever, RetrieverServer};
use retriever::{BlobReply, BlobRequest};
use signer::signer_client::SignerClient;
use signer::{BatchRetrieveRequest, RetrieveRequest};

/// Command line arguments
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// gRPC listen address
    #[arg(long, default_value = "0.0.0.0:34005")]
    grpc_listen_address: String,

    /// DA Node addresses (comma-separated)
    #[arg(long, default_value = "localhost:34001,localhost:34002,localhost:34003")]
    da_node_addresses: String,

    /// Number of nodes to skip for fault tolerance testing (0 = use all nodes)
    #[arg(long, default_value = "0")]
    skip_nodes: usize,
}

/// 将 DA Node 返回的序列化数据转换为 recovery 需要的格式
/// DA Node 存储: merkle_row().serialize_uncompressed() -> Vec<u8>
/// Recovery 需要: merkle_row().flat_map(...).collect::<Vec<u8>>() -> Vec<u8>
fn convert_raw_slice_to_recovery_format(raw_slice: &[u8]) -> Result<Vec<u8>> {
    // 反序列化得到 Vec<[u8; 32]>
    let merkle_row: Vec<[u8; 32]> = CanonicalDeserialize::deserialize_uncompressed_unchecked(raw_slice)
        .map_err(|e| anyhow!("Failed to deserialize slice: {:?}", e))?;
    
    // 展平成 Vec<u8>
    let flattened: Vec<u8> = merkle_row
        .into_iter()
        .flat_map(IntoIterator::into_iter)
        .collect();
    
    Ok(flattened)
}

/// Retriever service implementation
pub struct RetrieverService {
    da_node_addresses: Vec<String>,
    skip_nodes: usize,
}

impl RetrieverService {
    pub fn new(da_node_addresses: Vec<String>, skip_nodes: usize) -> Self {
        Self { da_node_addresses, skip_nodes }
    }

    /// 连接到 DA Node，设置较大的消息大小限制
    async fn connect_to_node(addr: &str) -> Result<SignerClient<Channel>> {
        let endpoint = format!("http://{}", addr);
        let channel = Channel::from_shared(endpoint.clone())?
            .connect()
            .await?;
        
        // 设置最大消息大小为 50MB
        let client = SignerClient::new(channel)
            .max_decoding_message_size(50 * 1024 * 1024)
            .max_encoding_message_size(50 * 1024 * 1024);
        
        Ok(client)
    }

    /// 探测节点负责的行模式 (row % node_count == ?)
    async fn probe_node_assignment(
        client: &mut SignerClient<Channel>,
        storage_root: &[u8],
        epoch: u64,
        quorum_id: u64,
        node_count: usize,
    ) -> Option<usize> {
        // 尝试请求 row 0, 1, 2 来确定节点负责哪种模式
        for probe_row in 0..node_count {
            let request = Request::new(BatchRetrieveRequest {
                requests: vec![RetrieveRequest {
                    epoch,
                    quorum_id,
                    storage_root: storage_root.to_vec(),
                    row_indexes: vec![probe_row as u32],
                }],
            });

            if let Ok(response) = client.batch_retrieve(request).await {
                let reply = response.into_inner();
                if !reply.encoded_slice.is_empty() && 
                   !reply.encoded_slice[0].encoded_slice.is_empty() &&
                   !reply.encoded_slice[0].encoded_slice[0].is_empty() {
                    return Some(probe_row);
                }
            }
        }
        None
    }

    /// Retrieve encoded slices from DA Nodes
    /// 链上使用 Round-Robin 分配: row % node_count == pattern
    /// 由于端口顺序和链上注册顺序可能不一致，需要先探测每个节点的分配模式
    async fn retrieve_from_da_nodes(
        &self,
        storage_root: &[u8],
        epoch: u64,
        quorum_id: u64,
    ) -> Result<BTreeMap<usize, Vec<u8>>> {
        let mut collected_slices: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let node_count = self.da_node_addresses.len();
        
        // 容错测试：跳过指定数量的节点
        // 修改：移除保护逻辑，允许跳过所有节点（用于反向测试）
        let nodes_to_use = if self.skip_nodes > 0 {
            let use_count = node_count.saturating_sub(self.skip_nodes);
            if use_count == 0 {
                warn!("All {} nodes are skipped (SKIP_NODES={}), recovery will fail", 
                      node_count, self.skip_nodes);
            } else {
                info!("Fault tolerance test: skipping {} node(s), using {} of {} nodes",
                      self.skip_nodes, use_count, node_count);
            }
            &self.da_node_addresses[..use_count]
        } else {
            &self.da_node_addresses[..]
        };
        
        for addr in nodes_to_use.iter() {
            if collected_slices.len() >= BLOB_ROW_N {
                info!("Already collected {} rows, enough for recovery", collected_slices.len());
                break;
            }

            info!("Connecting to DA Node: {}", addr);

            let mut client = match Self::connect_to_node(addr).await {
                Ok(c) => c,
                Err(e) => {
                    warn!("Failed to connect to DA Node {}: {:?}", addr, e);
                    continue;
                }
            };

            // 探测该节点负责的行模式
            let pattern = match Self::probe_node_assignment(
                &mut client, storage_root, epoch, quorum_id, node_count
            ).await {
                Some(p) => p,
                None => {
                    warn!("Could not determine assignment pattern for {}", addr);
                    continue;
                }
            };

            info!("Node {} handles rows where row % {} == {}", addr, node_count, pattern);

            // 计算该节点负责的所有行
            // 链上分配 BLOB_ROW_ENCODED (3072) 行，每个节点存储 1024 行
            // RS 3x 冗余：只需任意 BLOB_ROW_N (1024) 行即可恢复
            let assigned_rows: Vec<u32> = (0..BLOB_ROW_ENCODED as u32)
                .filter(|&row| (row as usize) % node_count == pattern)
                .collect();
            
            info!("Node {} is assigned {} rows (total encoded: {})", 
                  addr, assigned_rows.len(), BLOB_ROW_ENCODED);

            // 分批请求，每批 100 行，避免消息过大
            const BATCH_SIZE: usize = 100;
            for chunk in assigned_rows.chunks(BATCH_SIZE) {
                let request = Request::new(BatchRetrieveRequest {
                    requests: vec![RetrieveRequest {
                        epoch,
                        quorum_id,
                        storage_root: storage_root.to_vec(),
                        row_indexes: chunk.to_vec(),
                    }],
                });

                match client.batch_retrieve(request).await {
                    Ok(response) => {
                        let reply = response.into_inner();
                        for slices in reply.encoded_slice.iter() {
                            for (idx, slice_data) in slices.encoded_slice.iter().enumerate() {
                                if !slice_data.is_empty() && idx < chunk.len() {
                                    let row_idx = chunk[idx] as usize;
                                    if !collected_slices.contains_key(&row_idx) {
                                        // 转换数据格式
                                        match convert_raw_slice_to_recovery_format(slice_data) {
                                            Ok(converted) => {
                                                collected_slices.insert(row_idx, converted);
                                            }
                                            Err(e) => {
                                                warn!("Failed to convert slice {}: {:?}", row_idx, e);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("Failed to retrieve batch from {}: {:?}", addr, e);
                    }
                }
            }
            
            info!("Retrieved from {}, total collected: {} rows", addr, collected_slices.len());
        }

        if collected_slices.len() < BLOB_ROW_N {
            return Err(anyhow!(
                "Not enough rows collected: got {}, need {}",
                collected_slices.len(),
                BLOB_ROW_N
            ));
        }

        Ok(collected_slices)
    }
}

#[tonic::async_trait]
impl Retriever for RetrieverService {
    async fn retrieve_blob(
        &self,
        request: Request<BlobRequest>,
    ) -> Result<Response<BlobReply>, Status> {
        let req = request.into_inner();
        
        info!(
            "Received RetrieveBlob request: storage_root={}, epoch={}, quorum_id={}",
            hex::encode(&req.storage_root),
            req.epoch,
            req.quorum_id
        );

        // Step 1: Retrieve encoded slices from DA Nodes
        let slices = self
            .retrieve_from_da_nodes(&req.storage_root, req.epoch, req.quorum_id)
            .await
            .map_err(|e| {
                error!("Failed to retrieve from DA Nodes: {:?}", e);
                Status::internal(format!("Failed to retrieve from DA Nodes: {:?}", e))
            })?;

        info!("Retrieved {} rows from DA Nodes", slices.len());

        // Debug: 打印前几行的数据大小
        for (idx, (row_idx, data)) in slices.iter().take(5).enumerate() {
            info!("Row {}: index={}, size={} bytes", idx, row_idx, data.len());
        }
        info!("Expected row size: {} bytes (BLOB_UNIT={} * BLOB_COL_N={})", 
              32 * 1024, 32, 1024);

        // Step 2: Recover original data
        let recovered_data = zg_da_recovery::recover_from_da_slice(&slices)
            .map_err(|e| {
                error!("Failed to recover data: {:?}", e);
                Status::internal(format!("Failed to recover data: {:?}", e))
            })?;

        info!("Successfully recovered {} bytes", recovered_data.len());

        Ok(Response::new(BlobReply {
            data: recovered_data,
        }))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    let addr: SocketAddr = args.grpc_listen_address.parse()?;
    let da_node_addresses: Vec<String> = args
        .da_node_addresses
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();

    info!("Starting Retriever service on {}", addr);
    info!("DA Node addresses: {:?}", da_node_addresses);
    info!("Skip nodes for fault tolerance test: {}", args.skip_nodes);

    let retriever = RetrieverService::new(da_node_addresses, args.skip_nodes);

    Server::builder()
        .add_service(RetrieverServer::new(retriever))
        .serve(addr)
        .await?;

    Ok(())
}
