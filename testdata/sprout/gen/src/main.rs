//! Writes `../joinsplit_spend.json`: one valid Sprout JoinSplit (Groth16) that spends a note and
//! pays its value into the transparent pool.
//!
//! ```console
//! cargo run --release -- <sprout-groth16.params> > ../joinsplit_spend.json
//! ```
//!
//! The spent note is the only leaf of a Sprout tree, so `anchor` is that tree's root. All secrets
//! are fixed bytes. The proof binds the transaction only through `joinSplitPubKey` (in `h_sig`),
//! so a test signs a transaction for any height and consensus branch with `signingKey`.
//!
//! The 192 proof bytes are random: Groth16 proving draws fresh randomness, so each run writes
//! another valid proof. Every other byte of the file is the same on each run.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{convert::TryFrom, fs::File, io::BufReader};

use bellman::groth16::Parameters;
use bls12_381::Bls12;
use sha2::{compress256, digest::generic_array::GenericArray, Digest, Sha256};

const DEPTH: usize = 29;
const VPUB_NEW: u64 = 1_000_000;

/// SHA-256's compression function on one block, without padding.
fn compress(block: [u8; 64]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    compress256(&mut state, &[GenericArray::from(block)]);
    let mut out = [0; 32];
    for (o, s) in out.chunks_exact_mut(4).zip(state) {
        o.copy_from_slice(&s.to_be_bytes());
    }
    out
}

fn pair(l: [u8; 32], r: [u8; 32]) -> [u8; 32] {
    let mut block = [0; 64];
    block[..32].copy_from_slice(&l);
    block[32..].copy_from_slice(&r);
    compress(block)
}

/// The Sprout PRFs: `tag` is the top four bits, `x` a 252-bit key.
fn prf(tag: u8, mut x: [u8; 32], y: [u8; 32]) -> [u8; 32] {
    x[0] = (x[0] & 0x0f) | tag;
    pair(x, y)
}

fn note_commitment(a_pk: [u8; 32], value: u64, rho: [u8; 32], r: [u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0xb0]);
    h.update(a_pk);
    h.update(value.to_le_bytes());
    h.update(rho);
    h.update(r);
    h.finalize().into()
}

fn main() {
    let params = std::env::args().nth(1).expect("the path of sprout-groth16.params");
    let params = Parameters::<Bls12>::read(
        BufReader::with_capacity(1 << 20, File::open(params).expect("opens")),
        false,
    )
    .expect("reads");

    let signing_key = [0x51; 32];
    let pub_key = ed25519_zebra::VerificationKeyBytes::from(
        &ed25519_zebra::SigningKey::from(signing_key),
    );
    let pub_key: [u8; 32] = pub_key.into();

    // Keys are 252 bits.
    let sk = [[0x01; 32], [0x02; 32]];
    let value = [VPUB_NEW, 0];
    let rho = [[0x11; 32], [0x12; 32]];
    let r = [[0x21; 32], [0x22; 32]];
    let phi = [0x03; 32];
    let random_seed = [0x31; 32];
    let out_pk = [prf(0xc0, [0x04; 32], [0; 32]), prf(0xc0, [0x05; 32], [0; 32])];
    let out_r = [[0x41; 32], [0x42; 32]];

    // The path: leaf 0, every sibling an empty subtree.
    let mut path = vec![u8::try_from(DEPTH).unwrap()];
    let mut empty = vec![[0u8; 32]];
    for i in 0..DEPTH {
        empty.push(pair(empty[i], empty[i]));
    }
    for sibling in empty[..DEPTH].iter().rev() {
        path.push(32);
        path.extend(sibling);
    }
    path.extend([0; 8]);
    let path = <&[u8; 1 + 33 * DEPTH + 8]>::try_from(&path[..]).unwrap();
    let spent_cm = note_commitment(prf(0xc0, sk[0], [0; 32]), value[0], rho[0], r[0]);
    let anchor = empty[..DEPTH].iter().fold(spent_cm, |node, sibling| pair(node, *sibling));

    let nf = [prf(0xe0, sk[0], rho[0]), prf(0xe0, sk[1], rho[1])];
    let h_sig: [u8; 32] = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ZcashComputehSig")
        .to_state()
        .update(&random_seed)
        .update(&nf[0])
        .update(&nf[1])
        .update(&pub_key)
        .finalize()
        .as_bytes()
        .try_into()
        .unwrap();
    let macs = [prf(0x00, sk[0], h_sig), prf(0x40, sk[1], h_sig)];
    let out_rho = [prf(0x20, phi, h_sig), prf(0x60, phi, h_sig)];
    let cm = [
        note_commitment(out_pk[0], 0, out_rho[0], out_r[0]),
        note_commitment(out_pk[1], 0, out_rho[1], out_r[1]),
    ];

    let proof = zcash_proofs::sprout::create_proof(
        phi, anchor, h_sig, sk[0], value[0], rho[0], r[0], path, sk[1], value[1], rho[1], r[1],
        path, out_pk[0], 0, out_r[0], out_pk[1], 0, out_r[1], 0, VPUB_NEW, &params,
    );
    let pvk = bellman::groth16::prepare_verifying_key(&params.vk);
    let mut zkproof = [0; 192];
    proof.write(&mut zkproof[..]).unwrap();
    assert!(zcash_proofs::sprout::verify_proof(
        &zkproof, &anchor, &h_sig, &macs[0], &macs[1], &nf[0], &nf[1], &cm[0], &cm[1], 0, VPUB_NEW,
        &pvk,
    ));

    // The version 4 encoding of a JoinSplit description.
    let mut js = Vec::new();
    js.extend(0u64.to_le_bytes());
    js.extend(VPUB_NEW.to_le_bytes());
    js.extend(anchor);
    js.extend(nf.concat());
    js.extend(cm.concat());
    js.extend([0x09; 32]); // ephemeralKey: nobody can decrypt the empty outputs
    js.extend(random_seed);
    js.extend(macs.concat());
    js.extend(zkproof);
    js.extend([0; 2 * 601]);
    println!(
        "{{\n  \"_comment\": \"Written by testdata/sprout/gen; never edit by hand.\",\n  \
         \"signingKey\": \"{}\",\n  \"spentNoteCommitment\": \"{}\",\n  \"vpubNew\": {VPUB_NEW},\n  \
         \"joinSplit\": \"{}\"\n}}",
        hex::encode(signing_key),
        hex::encode(spent_cm),
        hex::encode(js)
    );
}
