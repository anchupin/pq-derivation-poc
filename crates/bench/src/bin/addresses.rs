//! Prints the addresses of the test phrase under both layouts, account indices 0 and 1,
//! deployment nonce 0. Layout B's are the registry's published ones; layout A's are new.

use bench::PHRASE;
use eth_account_types::{Layout, Root, bip39_seed, eip55, registry, restore};

fn main() {
    let root = Root::new(&bip39_seed(PHRASE, ""));
    let types = registry();

    println!("| Account | Type | A: \"default\" | B: label per type |");
    println!("| ---: | --- | --- | --- |");

    for account in 0..2 {
        let a = restore(&root, account, &types, Layout::Default);
        let b = restore(&root, account, &types, Layout::PerType);

        for ((label, address_a), (_, address_b)) in a.addresses.iter().zip(&b.addresses) {
            println!("| {account} | `{label}` | `{}` | `{}` |", eip55(address_a), eip55(address_b));
        }
    }
}
