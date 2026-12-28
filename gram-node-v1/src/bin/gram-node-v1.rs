#![forbid(unsafe_code)]

//! Phase V1-5 node entry point.
//!
//! `gram-node-v1` is the standalone pure-V1 node crate (legacy
//! `gram-node/src/lib.rs` stays untouched). `NodeV1` is an embedding API: it
//! needs operator-supplied chain id, database path, genesis policy,
//! RPC/Stratum settings and optional P2P endpoints. This bootstrap binary does
//! not guess those values; see `gram-node-v1/tests/v1_node.rs` for runnable
//! loopback examples and `gram_node_v1::NodeV1Config` for the typed
//! configuration.

use gram_node_v1 as v1_node;

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") => {
            println!("gram-node-v1 0.1.0 (pool_v1 phase V1-5)");
        }
        Some("--help") | Some("-h") => {
            println!("gram-node-v1 — embeddable pool_v1 node orchestration");
            println!("This binary exposes NodeV1 (v1_node.rs) and does not guess network secrets.");
            println!("Construct NodeV1Config and call NodeV1::open/from_storage, start, shutdown.");
        }
        _ => {
            eprintln!("gram-node-v1: NodeV1 is an embeddable node; no operator config was supplied.");
            eprintln!("Supply chain id, db path, genesis/RPC/Stratum/P2P settings via NodeV1Config.");
            eprintln!("See gram-node-v1/tests/v1_node.rs for a runnable loopback example.");
            std::process::exit(2);
        }
    }
    let _ = std::any::type_name::<v1_node::NodeV1>();
}
