use eth_account_types::bip39_seed;
use slip21::{Node, Slip28Path};
use zcash_bonsai::{Inputs, Mode, inputs, keygen, receiver, restore};

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn hex_array<const L: usize>(s: &str) -> [u8; L] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn root() -> Node {
    Node::master(&bip39_seed(PHRASE, "")).child(Slip28Path::ROOT_LABEL)
}

/// ZIP 273, the worked example of a single-key commitment.
#[test]
fn zip273_commitment() {
    let public_key = hex_array("c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12");

    let receiver = receiver(&public_key);

    assert_eq!(receiver[0], 1);
    assert_eq!(hex::encode(&receiver[1..]), "17dd8d3d7131697cd5ed50ee385fa59086385a1ae1297a4c4f90edd7b0608ac2");
}

/// Cases of `vectors/kat.json` in valargroup/bonsai 0.4.0: K and S in, public key out, in
/// both modes. They check how this crate calls the reference implementation.
#[test]
fn bonsai_kat_public_keys() {
    let cases = [
        (
            Mode::Regular,
            "c5d8ff92b1546b0e2dc0e7fa99bc53761528cfe2c6dbfc91b257680d2ec3e4f99abf5075162bcce1",
            "c7dafd90b356690c2fc2e5f89bbe5174172acde0",
            "c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12",
        ),
        (
            Mode::Regular,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
            "28292a2b2c2d2e2f303132333435363738393a3b",
            "28292a2b2c2d2e2f303132333435363738393a3bc3b04fb6b6e1fd1b7aebfcf02cb9fa69a2f816a4",
        ),
        (
            Mode::HighVolume,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
            "28292a2b2c2d2e2f303132333435363738393a3b",
            "28292a2b2c2d2e2f303132333435363738393a3bccd22e29a24b9a24307ae21f228240f0b4b6da1d",
        ),
    ];

    for (mode, k, s, public_key) in cases {
        let inputs = Inputs { k: hex_array(k), s: hex_array(s) };

        assert_eq!(hex::encode(keygen(&inputs, mode).public_key()), public_key, "{mode:?}");
    }
}

/// `K` and `S` are SLIP-0021 keys at the full SLIP-0028 path, derived here label by label
/// from the master secret: `K` from the two blocks `"K" / "0"` and `"K" / "1"`.
#[test]
fn inputs_follow_slip28_paths() {
    let seed = bip39_seed(PHRASE, "");
    let master = Node::master(&seed);

    for mode in Mode::ALL {
        let prefix: [&[u8]; 7] =
            [b"SLIP-0028", b"133", b"7", mode.script_type().as_bytes(), mode.scheme().as_bytes(), b"1", b"42"];
        let at = |tail: &[&[u8]]| {
            let mut labels = prefix.to_vec();
            labels.extend_from_slice(tail);
            master.derive(&labels).key()
        };

        let inputs = inputs(&root(), 7, mode, 1, 42);

        assert_eq!(inputs.k[..32], at(&[b"K", b"0"]));
        assert_eq!(inputs.k[32..], at(&[b"K", b"1"])[..8]);
        assert_eq!(inputs.s, at(&[b"S"])[..20]);
    }
}

/// The same proposed SLIP-0027 vectors as `slip-0027/vectors.json` (master secret of
/// "all all ... all"): the input values and the SHA-256 of the public key.
#[test]
fn slip27_registry_vectors() {
    let seed = hex::decode("c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8").unwrap();
    let master = Node::master(&seed);
    let expected = include_str!("slip27-bonsai.txt");

    for line in expected.lines().filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = line.split(' ').collect();
        let [scheme, k, s, public_key_hash] = fields[..] else { panic!("bad line {line}") };
        let mode = Mode::ALL.into_iter().find(|m| m.scheme() == scheme).unwrap();
        let node = master.derive(&[b"SLIP-9999", b"0", scheme.as_bytes()]);
        let mut inputs = Inputs { k: [0; 40], s: [0; 20] };

        slip21::input_value(&node, b"K", &mut inputs.k);
        slip21::input_value(&node, b"S", &mut inputs.s);

        assert_eq!(hex::encode(inputs.k), k, "{scheme}");
        assert_eq!(hex::encode(inputs.s), s, "{scheme}");
        assert_eq!(sha256(&keygen(&inputs, mode).public_key()), public_key_hash, "{scheme}");
    }
}

/// A restore that finds nothing generates 2 × 20 keys; one used address at index 3 of the
/// external chain moves the end of that scan to index 23.
#[test]
fn discovery_gap() {
    let root = root();

    let empty = restore(&root, 0, Mode::Regular, |_, _, _| false);
    assert_eq!((empty.keygens, empty.used.len()), (40, 0));

    let one = restore(&root, 0, Mode::Regular, |change, index, _| (change, index) == (0, 3));
    assert_eq!((one.keygens, one.used.len()), (44, 1));
}

fn sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}
