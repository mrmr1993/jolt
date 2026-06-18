#![cfg_attr(feature = "guest", no_std)]

use jolt_inlines_secp256k1::{ecdsa_verify, Secp256k1Fr, Secp256k1Point, UnwrapOrSpoilProof};

#[jolt::provable(heap_size = 300000, max_trace_length = 1048576)]
fn secp256k1_ecdsa_verify_2sig(
    z1: [u64; 4], r1: [u64; 4], s1: [u64; 4], q1: [u64; 8],
    z2: [u64; 4], r2: [u64; 4], s2: [u64; 4], q2: [u64; 8],
    z3: [u64; 4], r3: [u64; 4], s3: [u64; 4], q3: [u64; 8],
) {
    let z1 = Secp256k1Fr::from_u64_arr(&z1).unwrap_or_spoil_proof();
    let r1 = Secp256k1Fr::from_u64_arr(&r1).unwrap_or_spoil_proof();
    let s1 = Secp256k1Fr::from_u64_arr(&s1).unwrap_or_spoil_proof();
    let q1 = Secp256k1Point::from_u64_arr(&q1).unwrap_or_spoil_proof();
    ecdsa_verify(z1, r1, s1, q1).unwrap_or_spoil_proof();

    let z2 = Secp256k1Fr::from_u64_arr(&z2).unwrap_or_spoil_proof();
    let r2 = Secp256k1Fr::from_u64_arr(&r2).unwrap_or_spoil_proof();
    let s2 = Secp256k1Fr::from_u64_arr(&s2).unwrap_or_spoil_proof();
    let q2 = Secp256k1Point::from_u64_arr(&q2).unwrap_or_spoil_proof();
    ecdsa_verify(z2, r2, s2, q2).unwrap_or_spoil_proof();

    let z3 = Secp256k1Fr::from_u64_arr(&z3).unwrap_or_spoil_proof();
    let r3 = Secp256k1Fr::from_u64_arr(&r3).unwrap_or_spoil_proof();
    let s3 = Secp256k1Fr::from_u64_arr(&s3).unwrap_or_spoil_proof();
    let q3 = Secp256k1Point::from_u64_arr(&q3).unwrap_or_spoil_proof();
    ecdsa_verify(z3, r3, s3, q3).unwrap_or_spoil_proof();
}
