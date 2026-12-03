// v2 prove-to-issue circuit.
//
// Proves, without revealing the ID:
//   1. the holder knows an ID message signed by the government key
//      (ECDSA P-256 over SHA-256, the same primitives as passports and mDLs);
//   2. the birthdate inside that message puts the holder over 16 / 18 / 21
//      on the public date `today`;
//   3. a nullifier derived from the signature, so one ID cannot mint
//      unlimited credentials.
// `binding` ties the proof to the holder's BBS commitment, so the proof can't
// be lifted and reused with someone else's link secret.
//
// ID message layout (52 bytes, signed by the government):
//   0..4    "ZKID"
//   4..8    birthdate as a big-endian u32, yyyymmdd
//   8..20   document number, 12 ASCII bytes
//   20..52  SHA-256 of the holder's name

global MSG_LEN: u32 = 52;
// "zkage-nullifier-v1" as a field element: domain separation for the nullifier.
global NULLIFIER_DOMAIN: Field = 0x7a6b6167652d6e756c6c69666965722d7631;

// SHA-256 of a message that fits in a single 64-byte block.
fn sha256_52(msg: [u8; MSG_LEN]) -> [u8; 32] {
    let mut block: [u8; 64] = [0; 64];
    for i in 0..MSG_LEN {
        block[i] = msg[i];
    }
    block[MSG_LEN] = 0x80;
    // Message length in bits (52 * 8 = 416 = 0x01a0), big-endian.
    block[62] = 0x01;
    block[63] = 0xa0;
    let mut words: [u32; 16] = [0; 16];
    for i in 0..16 {
        words[i] = ((block[4 * i] as u32) << 24)
            | ((block[4 * i + 1] as u32) << 16)
            | ((block[4 * i + 2] as u32) << 8)
            | (block[4 * i + 3] as u32);
    }
    let iv: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let state = std::hash::sha256_compression(words, iv);
    let mut out: [u8; 32] = [0; 32];
    for i in 0..8 {
        out[4 * i] = (state[i] >> 24) as u8;
        out[4 * i + 1] = (state[i] >> 16) as u8;
        out[4 * i + 2] = (state[i] >> 8) as u8;
        out[4 * i + 3] = state[i] as u8;
    }
    out
}

fn bytes_to_field<let N: u32>(bytes: [u8; N]) -> Field {
    let mut acc: Field = 0;
    for i in 0..N {
        acc = acc * 256 + bytes[i] as Field;
    }
    acc
}

fn main(
    id_message: [u8; MSG_LEN],
    signature: [u8; 64],
    gov_key_x: pub [u8; 32],
    gov_key_y: pub [u8; 32],
    today: pub u32,
    binding: pub Field,
) -> pub (bool, bool, bool, Field) {
    // Constrains `binding` so it is part of the statement being proven.
    assert(binding != 0, "missing commitment binding");

    assert(id_message[0] == 0x5a, "not an ID message"); // Z
    assert(id_message[1] == 0x4b, "not an ID message"); // K
    assert(id_message[2] == 0x49, "not an ID message"); // I
    assert(id_message[3] == 0x44, "not an ID message"); // D

    let digest = sha256_52(id_message);
    assert(
        std::ecdsa_secp256r1::verify_signature(gov_key_x, gov_key_y, signature, digest),
        "government signature does not verify",
    );

    let birth = ((id_message[4] as u32) << 24)
        | ((id_message[5] as u32) << 16)
        | ((id_message[6] as u32) << 8)
        | (id_message[7] as u32);
    assert(birth <= today, "birthdate is in the future");

    // yyyymmdd + N years is a plain integer comparison.
    let over_16 = birth + 160000 <= today;
    let over_18 = birth + 180000 <= today;
    let over_21 = birth + 210000 <= today;

    // The signature's r value is unpredictable without the government key and
    // fixed for a given document, so the issuer can't brute-force it back to a
    // document number. (The government itself could, if it colluded.)
    let mut r_hi: [u8; 16] = [0; 16];
    let mut r_lo: [u8; 16] = [0; 16];
    for i in 0..16 {
        r_hi[i] = signature[i];
        r_lo[i] = signature[16 + i];
    }
    let nullifier = std::hash::pedersen_hash([bytes_to_field(r_hi), bytes_to_field(r_lo), NULLIFIER_DOMAIN]);

    (over_16, over_18, over_21, nullifier)
}

#[test]
fn sha256_matches_known_vector() {
    // SHA-256("ZKID" followed by 48 zero bytes), computed with Node's crypto.
    let mut msg: [u8; MSG_LEN] = [0; MSG_LEN];
    msg[0] = 0x5a;
    msg[1] = 0x4b;
    msg[2] = 0x49;
    msg[3] = 0x44;
    let expected: [u8; 32] = [0xf2, 0x8d, 0xd0, 0xa5, 0x14, 0x92, 0xf2, 0x4e, 0xe9, 0xdb, 0x8e, 0xb1, 0xea, 0x50, 0xcb, 0xbf, 0xa3, 0xb0, 0x1e, 0x4d, 0xaf, 0x4f, 0xed, 0xa1, 0x13, 0x39, 0xd9, 0x04, 0x0e, 0x49, 0xaf, 0x47];
    assert(sha256_52(msg) == expected);
}
