use augnet_ledger::block::{MAINNET_ENABLED, TESTNET_CHAIN_ID};
use augnet_ledger::pq_sig::DualKeypair;
use augnet_ledger::stealth::StealthKeypair;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("info");
    match cmd {
        "info" => {
            println!(
                "{{\"binary\":\"augnet-ledger\",\"chain_id\":\"{}\",\"mainnet_enabled\":{},\"sig_suite\":\"Ed25519+BLAKE3-WOTS+-Merkle\",\"stealth\":\"Ristretto255+Pedersen\",\"rails\":[\"FiatUsageCredits\",\"TestnetCredits\",\"HTLC-BitcoinLightningTestnet\"]}}",
                TESTNET_CHAIN_ID, MAINNET_ENABLED
            );
        }
        "stealth-addr" => {
            let kp = StealthKeypair::generate();
            let pub_addr = kp.public_address();
            println!("{}", serde_json::to_string_pretty(&pub_addr).unwrap());
        }
        "keygen" => {
            let kp = DualKeypair::generate();
            println!(
                "{}",
                serde_json::to_string_pretty(&kp.public_key()).unwrap()
            );
        }
        _ => {
            eprintln!("usage: augnet-ledger info|stealth-addr|keygen");
            std::process::exit(2);
        }
    }
}
