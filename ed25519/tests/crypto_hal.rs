#![cfg(all(feature = "krabi-crypto-hal", feature = "fixed-bigint"))]

use ed25519_heapless::crypto_hal::{Soft, SoftSecret, Unblinded};
use ed25519_heapless::hazmat::{clamp, x25519, x25519_base};
use fixed_bigint::FixedUInt;
use krabi_crypto_hal::alg::X25519;
use krabi_crypto_hal::{Error as _, ErrorKind, KeyExchange};

type U256 = FixedUInt<u32, 8, const_num_traits::Ct>;
/// Wider than the field, as a consumer with one carrier for every
/// algorithm has.
type Wide = FixedUInt<u32, 16, const_num_traits::Ct>;
type Narrow = FixedUInt<u32, 4, const_num_traits::Ct>;
type Plain = Soft<U256>;

fn hex(text: &str) -> [u8; 32] {
    let mut out = [0; 32];
    for (octet, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *octet = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    out
}

// RFC 7748 §6.1.
const ALICE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

/// Both ends of an exchange, as a protocol written against the trait runs
/// them. Returns each side's public key and shared secret.
fn exchange<A, B>(
    a: &mut A,
    b: &mut B,
    a_entropy: &[u8; 32],
    b_entropy: &[u8; 32],
) -> Result<[[u8; 32]; 4], ErrorKind>
where
    A: KeyExchange<X25519>,
    B: KeyExchange<X25519>,
{
    let (mut a_public, mut b_public) = ([0; 32], [0; 32]);
    let a_secret = a.generate(a_entropy, &mut a_public).map_err(|e| e.kind())?;
    let b_secret = b.generate(b_entropy, &mut b_public).map_err(|e| e.kind())?;
    let (mut a_shared, mut b_shared) = ([0; 32], [0; 32]);
    a.agree(a_secret, &b_public, &mut a_shared)
        .map_err(|e| e.kind())?;
    b.agree(b_secret, &a_public, &mut b_shared)
        .map_err(|e| e.kind())?;
    Ok([a_public, b_public, a_shared, b_shared])
}

fn assert_rfc7748<A, B>(a: &mut A, b: &mut B)
where
    A: KeyExchange<X25519>,
    B: KeyExchange<X25519>,
{
    let result = exchange(a, b, &hex(ALICE), &hex(BOB)).unwrap();
    assert_eq!(
        result,
        [hex(ALICE_PUBLIC), hex(BOB_PUBLIC), hex(SHARED), hex(SHARED)]
    );
}

fn entropy(seed: u8) -> [u8; 32] {
    core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 7))
}

/// u-coordinates whose shared secret is all zeros, in the order: 0
/// (order 2), 1 (order 4, on the curve), p - 1 (order 4, on the twist), the
/// two of order 8, and the non-canonical p and p + 1, which reduce to the
/// first two.
const LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

fn assert_low_order_rejected<M: KeyExchange<X25519>>(machine: &mut M) {
    for peer in LOW_ORDER {
        let secret = machine.generate(&entropy(1), &mut [0; 32]).unwrap();
        let mut shared = [0xaa; 32];
        assert_eq!(
            machine
                .agree(secret, &hex(peer), &mut shared)
                .map_err(|e| e.kind()),
            Err(ErrorKind::InvalidInput)
        );
        assert_eq!(shared, [0; 32]);
    }
}

#[test]
fn the_rfc_7748_exchange() {
    assert_rfc7748(&mut Plain::new(), &mut Plain::new());
}

#[test]
fn a_wide_carrier_gives_the_same_exchange() {
    assert_rfc7748(&mut Soft::<Wide>::new(), &mut Plain::new());
}

#[test]
fn a_carrier_narrower_than_the_field_is_unsupported() {
    let mut machine = Soft::<Narrow>::new();
    let mut public = [0xaa; 32];
    assert_eq!(
        machine.generate(&entropy(1), &mut public).err(),
        Some(ErrorKind::Unsupported)
    );
    assert_eq!(public, [0; 32]);
}

#[test]
fn a_narrow_carrier_cannot_agree_and_clears_the_output() {
    let secret = Plain::new().generate(&entropy(1), &mut [0; 32]).unwrap();
    let mut shared = [0xaa; 32];
    assert_eq!(
        Soft::<Narrow>::new().agree(secret, &hex(BOB_PUBLIC), &mut shared),
        Err(ErrorKind::Unsupported)
    );
    assert_eq!(shared, [0; 32]);
}

#[test]
fn a_low_order_peer_is_rejected_and_the_output_cleared() {
    assert_low_order_rejected(&mut Plain::new());
}

#[test]
fn entropy_is_clamped() {
    for raw in [[0; 32], [0xff; 32]] {
        let clamped = clamp(raw);
        assert_ne!(raw, clamped);
        let peer = entropy(9);
        assert_eq!(
            exchange(&mut Plain::new(), &mut Plain::new(), &raw, &peer).unwrap(),
            exchange(&mut Plain::new(), &mut Plain::new(), &clamped, &peer).unwrap()
        );
    }
}

#[test]
fn a_lent_machine_runs_the_exchange() {
    let (mut a, mut b) = (Plain::new(), Plain::new());
    assert_rfc7748(&mut &mut a, &mut &mut b);
}

#[test]
fn an_unblinded_secret_is_the_scalar_alone() {
    assert_eq!(size_of::<SoftSecret<Unblinded>>(), 32);
}

#[test]
fn the_top_bit_of_the_peer_is_ignored() {
    let mut machine = Plain::new();
    let mut peer = hex(BOB_PUBLIC);
    peer[31] |= 0x80;
    let secret = machine.generate(&hex(ALICE), &mut [0; 32]).unwrap();
    let mut shared = [0; 32];
    machine.agree(secret, &peer, &mut shared).unwrap();
    assert_eq!(shared, hex(SHARED));
}

#[test]
fn the_machine_matches_the_free_functions() {
    let mut machine = Plain::new();
    for seed in 0..8 {
        let (own, other) = (entropy(seed), entropy(seed + 100));
        let peer = x25519_base::<U256>(&other).unwrap();
        let mut public = [0; 32];
        let secret = machine.generate(&own, &mut public).unwrap();
        let mut shared = [0; 32];
        machine.agree(secret, &peer, &mut shared).unwrap();
        assert_eq!(public, x25519_base::<U256>(&own).unwrap());
        assert_eq!(shared, x25519::<U256>(&own, &peer).unwrap());
    }
}

#[test]
fn an_abandoned_secret_is_discarded() {
    let mut machine = Plain::new();
    let secret = machine.generate(&entropy(3), &mut [0; 32]).unwrap();
    assert_eq!(machine.discard_secret(secret), Ok(()));
}

#[cfg(any(feature = "sha512-hmac-sha512", feature = "sha512-sha2"))]
mod blinded {
    use ed25519_heapless::crypto_hal::Blinded;

    use super::{
        Plain, Soft, U256, Wide, assert_low_order_rejected, assert_rfc7748, entropy, exchange,
    };

    type Masked = Soft<U256, U256, Blinded>;

    #[test]
    fn the_rfc_7748_exchange() {
        assert_rfc7748(&mut Masked::new(), &mut Masked::new());
        assert_rfc7748(&mut Soft::<Wide, Wide, Blinded>::new(), &mut Plain::new());
    }

    #[test]
    fn a_blinded_machine_agrees_with_a_plain_one() {
        for seed in 0..16 {
            let (a, b) = (entropy(seed), entropy(seed + 100));
            let masked = exchange(&mut Masked::new(), &mut Masked::new(), &a, &b).unwrap();
            let plain = exchange(&mut Plain::new(), &mut Plain::new(), &a, &b).unwrap();
            assert_eq!(masked, plain);
            assert_eq!(masked[2], masked[3]);
        }
    }

    #[test]
    fn a_low_order_peer_is_rejected_and_the_output_cleared() {
        assert_low_order_rejected(&mut Masked::new());
    }
}

#[cfg(any(feature = "sha512-hmac-sha512", feature = "sha512-sha2"))]
mod eddsa {
    use ed25519_heapless::VerifyingKey;
    use ed25519_heapless::crypto_hal::{Blinded, Soft};
    use fixed_bigint::FixedUInt;
    use krabi_crypto_hal::alg::Ed25519;
    use krabi_crypto_hal::{Error as _, ErrorKind, Sign, Verify, VerifyError};
    use signature::Verifier;

    use super::{Narrow, U256, Wide, entropy, hex};

    type Public = FixedUInt<u32, 8>;
    type NarrowPublic = FixedUInt<u32, 4>;
    type WidePublic = FixedUInt<u32, 16>;
    type Plain = Soft<Public, U256>;
    type Masked = Soft<Public, U256, Blinded>;

    fn hex64(text: &str) -> [u8; 64] {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&hex(&text[..64]));
        out[32..].copy_from_slice(&hex(&text[64..]));
        out
    }

    /// RFC 8032 §7.1, tests 1 to 3: seed, public key, message, signature.
    const RFC_8032: [(&str, &str, &[u8], &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            &[],
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            &[0xaf, 0x82],
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    /// The group order, little-endian.
    const ORDER: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

    /// A protocol's use of a signing key it was handed: publish the key,
    /// sign, and check the result as its peer would.
    fn sign_and_check<M>(
        machine: &mut M,
        key: &krabi_crypto_hal::SigningKey<Ed25519, M::SigningKey>,
        message: &[u8],
        entropy: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 64]), ErrorKind>
    where
        M: Sign<Ed25519> + Verify<Ed25519>,
    {
        let (mut public, mut signature) = ([0; 32], [0; 64]);
        machine.public_key(key, &mut public).map_err(|e| e.kind())?;
        machine
            .sign(key, message, entropy, &mut signature)
            .map_err(|e| e.kind())?;
        assert!(machine.verify(message, &public, &signature).is_ok());
        Ok((public, signature))
    }

    #[test]
    fn the_rfc_8032_signatures() {
        let mut machine = Plain::new();
        for (seed, public, message, signature) in RFC_8032 {
            let key = machine.import_signing_key(&hex(seed)).unwrap();
            assert_eq!(
                sign_and_check(&mut machine, &key, message, &entropy(1)),
                Ok((hex(public), hex64(signature)))
            );
            assert_eq!(
                sign_and_check(&mut &mut machine, &key, message, &entropy(2)),
                Ok((hex(public), hex64(signature)))
            );
            assert_eq!(machine.destroy_signing_key(key), Ok(()));
        }
    }

    fn assert_rfc_8032<M>(
        machine: &mut M,
        key: &krabi_crypto_hal::SigningKey<Ed25519, M::SigningKey>,
    ) where
        M: Sign<Ed25519> + Verify<Ed25519>,
    {
        let (_, public, message, _) = RFC_8032[2];
        let (signed_public, _) = sign_and_check(machine, key, message, &entropy(1)).unwrap();
        assert_eq!(signed_public, hex(public));
    }

    #[test]
    fn one_constant_time_carrier_serves_the_whole_machine() {
        let mut machine = Soft::<U256>::new();
        let (seed, public, message, signature) = RFC_8032[2];
        let key = machine.import_signing_key(&hex(seed)).unwrap();
        assert_eq!(
            sign_and_check(&mut machine, &key, message, &entropy(1)),
            Ok((hex(public), hex64(signature)))
        );
        super::assert_rfc7748(&mut machine, &mut Soft::<U256>::new());
    }

    #[test]
    fn wide_carriers_sign_and_verify() {
        let mut blinded = Soft::<WidePublic, Wide, Blinded>::new();
        let key = blinded.import_signing_key(&hex(RFC_8032[2].0)).unwrap();
        assert_rfc_8032(&mut blinded, &key);

        let mut single = Soft::<Wide>::new();
        let key = single.import_signing_key(&hex(RFC_8032[2].0)).unwrap();
        assert_rfc_8032(&mut single, &key);
    }

    #[test]
    fn a_blinded_machine_hedges_with_the_entropy() {
        let mut machine = Masked::new();
        let (seed, public, message, deterministic) = RFC_8032[2];
        let key = machine.import_signing_key(&hex(seed)).unwrap();

        let (one_public, one) = sign_and_check(&mut machine, &key, message, &entropy(1)).unwrap();
        let (_, same) = sign_and_check(&mut machine, &key, message, &entropy(1)).unwrap();
        let (_, other) = sign_and_check(&mut machine, &key, message, &entropy(2)).unwrap();
        assert_eq!(one_public, hex(public));
        assert_eq!(one, same);
        assert_ne!(one, other);
        assert_ne!(one, hex64(deterministic));

        VerifyingKey::<Public>::from_bytes(one_public)
            .verify(message, &one)
            .unwrap();
    }

    #[test]
    fn a_wrong_message_key_or_signature_is_a_verdict() {
        let mut machine = Soft::<Public>::new();
        let (_, public, message, signature) = RFC_8032[1];
        let (public, signature) = (hex(public), hex64(signature));
        assert_eq!(machine.verify(message, &public, &signature), Ok(()));

        assert_eq!(
            machine.verify(&[0x73], &public, &signature),
            Err(VerifyError::Invalid)
        );
        assert_eq!(
            machine.verify(message, &hex(RFC_8032[0].1), &signature),
            Err(VerifyError::Invalid)
        );
        for index in [0, 31, 32, 63] {
            let mut bad = signature;
            bad[index] ^= 1;
            assert_eq!(
                machine.verify(message, &public, &bad),
                Err(VerifyError::Invalid)
            );
        }
        // No point has this encoding: y = p + 2 is not canonical.
        let mut no_point = [0xff; 32];
        no_point[0] = 0xef;
        no_point[31] = 0x7f;
        assert_eq!(
            machine.verify(message, &no_point, &signature),
            Err(VerifyError::Invalid)
        );

        // y = p + 1, the identity written non-canonically, as R.
        let mut bad_r = signature;
        bad_r[..32].copy_from_slice(&no_point);
        bad_r[0] = 0xee;
        assert_eq!(
            machine.verify(message, &public, &bad_r),
            Err(VerifyError::Invalid)
        );
    }

    #[test]
    fn s_equal_to_the_group_order_is_rejected() {
        let mut machine = Soft::<Public>::new();
        let (_, public, message, signature) = RFC_8032[0];
        let mut at_order = hex64(signature);
        at_order[32..].copy_from_slice(&hex(ORDER));
        assert_eq!(
            machine.verify(message, &hex(public), &at_order),
            Err(VerifyError::Invalid)
        );
    }

    #[test]
    fn s_plus_the_group_order_is_rejected() {
        let mut machine = Soft::<Public>::new();
        let (_, public, message, signature) = RFC_8032[0];
        let mut malleated = hex64(signature);
        let mut carry = 0;
        for (octet, order) in malleated[32..].iter_mut().zip(hex(ORDER)) {
            let sum = u16::from(*octet) + u16::from(order) + carry;
            *octet = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(
            machine.verify(message, &hex(public), &malleated),
            Err(VerifyError::Invalid)
        );
    }

    #[test]
    fn a_narrow_carrier_is_a_fault_and_not_a_verdict() {
        let (_, public, message, signature) = RFC_8032[0];
        assert_eq!(
            Soft::<NarrowPublic>::new().verify(message, &hex(public), &hex64(signature)),
            Err(VerifyError::Machine(ErrorKind::Unsupported))
        );
        assert_eq!(
            Soft::<Public, Narrow>::new()
                .import_signing_key(&[1; 32])
                .err(),
            Some(ErrorKind::Unsupported)
        );
    }
}
