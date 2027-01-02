//! A software machine for the `krabi-crypto-hal` traits: X25519 as
//! [`KeyExchange`] and, with a SHA-512 backend, Ed25519 as `Verify` and
//! `Sign`.
//!
//! A consumer written against those traits can run on [`Soft`] or on any
//! other machine that implements them. `Soft` is zero-sized; its methods call
//! the same functions as the key types and [`hazmat`](crate::hazmat).

use core::marker::PhantomData;

use krabi_crypto_hal::alg::X25519;
use krabi_crypto_hal::{ErrorKind, ErrorType, KeyExchange, KxParams, Secret};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::curve25519_field::CurveSetupError;
use crate::x25519::{BASE_U_BYTES, x25519, x25519_blinded_from_parts};
use crate::x25519_kem::X25519Backend;
pub use crate::x25519_kem::{Blinded, Unblinded};
#[cfg(any(feature = "sha512-hmac-sha512", feature = "sha512-sha2"))]
pub use eddsa::VerifyCarrier;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Unblinded {}
    impl Sealed for super::Blinded {}
}

/// Whether a machine masks its ladder against power and EM analysis.
/// Implemented for [`Unblinded`], and for [`Blinded`] when the crate has a
/// SHA-512 backend to derive the masks with.
///
/// A blinded machine masks both ladders of an exchange, `k·9` in `generate`
/// and `k·u` in `agree`, with a 32-bit scalar mask and a projective
/// coordinate mask each. This costs about twice as much as an unblinded
/// exchange.
///
/// The machine holds no RNG. `generate` hashes its entropy once with
/// SHA-512, unmasked: part of the digest masks its own ladder, and a hash of
/// the rest gives the masks the secret carries for `agree`. `agree` consumes
/// the secret, so as long as each `generate` gets fresh entropy, as the HAL
/// requires, no mask is used twice.
///
/// A blinded machine also masks Ed25519. A signature keeps the RFC 8032
/// nonce, so it is the same for any entropy; the entropy is hashed with the
/// public key and the message into the masks of `r·G` and the split of the
/// secret scalar in `k·a`. Importing a key masks `a·G` the same way.
///
/// The hash buffers what it is given: the X25519 scalar, which is the
/// entropy of `generate`, the entropy of a signature or an import, and the
/// message. With `sha512-sha2` that buffer is wiped when the hash is
/// dropped; `hmac-sha512` leaves it on the stack.
pub trait Hardening: sealed::Sealed + 'static {
    const BLIND: bool;
    #[doc(hidden)]
    type Masks: MaskState;
}

#[doc(hidden)]
pub trait MaskState: Sized {
    /// The masks for `generate`'s ladder and for `agree`'s.
    fn derive(entropy: &[u8; 32]) -> (Self, Self);
    fn scalar(&self) -> u32;
    fn coord(&self) -> &[u8; 32];
}

impl MaskState for () {
    fn derive(_: &[u8; 32]) -> (Self, Self) {
        ((), ())
    }

    fn scalar(&self) -> u32 {
        0
    }

    fn coord(&self) -> &[u8; 32] {
        &[0; 32]
    }
}

impl Hardening for Unblinded {
    const BLIND: bool = false;
    type Masks = ();
}

#[cfg(any(feature = "sha512-hmac-sha512", feature = "sha512-sha2"))]
mod masks {
    use zeroize::Zeroizing;

    use super::{Blinded, Hardening, MaskState};
    use crate::strict_sign::sha512;

    const GENERATE_DOMAIN: &[u8] = b"ed25519_heapless x25519 generate mask";
    const AGREE_DOMAIN: &[u8] = b"ed25519_heapless x25519 agree mask";
    const MASK_OCTETS: usize = 36;

    #[doc(hidden)]
    pub struct Masks {
        scalar: Zeroizing<[u8; 4]>,
        coord: Zeroizing<[u8; 32]>,
    }

    impl Masks {
        fn from_octets(octets: &[u8]) -> Self {
            let (scalar_octets, rest) = octets.split_at(4);
            let mut scalar = Zeroizing::new([0; 4]);
            let mut coord = Zeroizing::new([0; 32]);
            scalar.copy_from_slice(scalar_octets);
            coord.copy_from_slice(&rest[..32]);
            Self { scalar, coord }
        }
    }

    impl MaskState for Masks {
        fn derive(entropy: &[u8; 32]) -> (Self, Self) {
            let first = sha512(&[GENERATE_DOMAIN, entropy]);
            let (generate, seed) = first.split_at(MASK_OCTETS);
            let second = sha512(&[AGREE_DOMAIN, seed]);
            (Self::from_octets(generate), Self::from_octets(&second[..]))
        }

        fn scalar(&self) -> u32 {
            u32::from_le_bytes(*self.scalar)
        }

        fn coord(&self) -> &[u8; 32] {
            &self.coord
        }
    }

    impl Hardening for Blinded {
        const BLIND: bool = true;
        type Masks = Masks;
    }

    #[cfg(test)]
    mod tests {
        use super::{MaskState, Masks};

        fn pairs(entropy: &[u8; 32]) -> [(u32, [u8; 32]); 2] {
            let (generate, agree) = Masks::derive(entropy);
            [generate, agree].map(|masks| (masks.scalar(), *masks.coord()))
        }

        #[test]
        fn masks_are_set_and_differ_by_ladder_and_entropy() {
            let [generate, agree] = pairs(&[7; 32]);
            assert_eq!([generate, agree], pairs(&[7; 32]));

            let [other_generate, other_agree] = pairs(&[8; 32]);
            for (one, other) in [
                (generate, agree),
                (generate, other_generate),
                (agree, other_agree),
            ] {
                assert_ne!(one.0, 0);
                assert_ne!(one.1, [0; 32]);
                assert_ne!(one.0, other.0);
                assert_ne!(one.1, other.1);
            }
        }
    }
}

/// Curve25519 in software.
///
/// - `Tv` carries verification, which works on public data. A
///   variable-time carrier verifies faster; a constant-time one lets a
///   machine run on a single carrier, `Soft<Carrier>`.
/// - `Tct` is the constant-time carrier for key exchange and signing.
/// - `H` is [`Unblinded`] or [`Blinded`].
///
/// A carrier narrower than 256 bits makes every operation on it return
/// [`ErrorKind::Unsupported`].
#[allow(clippy::type_complexity)] // a variance marker
pub struct Soft<Tv, Tct = Tv, H = Unblinded>(PhantomData<fn() -> (Tv, Tct, H)>);

impl<Tv, Tct, H> Soft<Tv, Tct, H> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<Tv, Tct, H> ErrorType for Soft<Tv, Tct, H> {
    type Error = ErrorKind;
}

impl<Tv, Tct, H> Default for Soft<Tv, Tct, H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Tv, Tct, H> Clone for Soft<Tv, Tct, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Tv, Tct, H> Copy for Soft<Tv, Tct, H> {}

impl<Tv, Tct, H> core::fmt::Debug for Soft<Tv, Tct, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Soft")
    }
}

/// An ephemeral scalar and, on a blinded machine, the masks for its one
/// agreement. Both are wiped when it is dropped.
pub struct SoftSecret<H: Hardening = Unblinded> {
    scalar: Zeroizing<[u8; 32]>,
    masks: H::Masks,
}

impl<H: Hardening> core::fmt::Debug for SoftSecret<H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SoftSecret(..)")
    }
}

fn unsupported(_: CurveSetupError) -> ErrorKind {
    ErrorKind::Unsupported
}

fn ladder<T, H>(scalar: &[u8; 32], u: &[u8; 32], masks: &H::Masks) -> Result<[u8; 32], ErrorKind>
where
    T: X25519Backend,
    H: Hardening,
    for<'a> &'a T: const_num_traits::WrappingAdd<Output = T>
        + const_num_traits::WrappingSub<Output = T>
        + const_num_traits::ToBytes<Bytes = <T as const_num_traits::ToBytes>::Bytes>,
    <T as const_num_traits::ToBytes>::Bytes: Zeroize,
{
    if H::BLIND {
        x25519_blinded_from_parts::<T>(scalar, u, masks.scalar(), masks.coord())
    } else {
        x25519::<T>(scalar, u)
    }
    .map_err(unsupported)
}

#[cfg(any(feature = "sha512-hmac-sha512", feature = "sha512-sha2"))]
mod eddsa {
    use const_num_traits::{Ct, HasPersonality, Nct};
    use krabi_crypto_hal::alg::Ed25519;
    use krabi_crypto_hal::{ErrorKind, Sign, SignParams, SigningKey, Verify, VerifyError};
    use rand_core::{TryCryptoRng, TryRng};
    use zeroize::{Zeroize, Zeroizing};

    use super::{Hardening, Soft, unsupported};
    use crate::curve25519_field::{
        Curve25519Field, Curve25519FieldCt, CurveSetupError, VerifyField,
    };
    use crate::signing_key::{Nonce, SignError, sign, sign_masked};
    use crate::strict::verify_with_field;
    use crate::strict_sign::sha512;
    use crate::{SignBackend, UnsignedModularInt, VerifyBackend};

    const SIGN_DOMAIN: &[u8] = b"ed25519_heapless sign mask";
    const IMPORT_DOMAIN: &[u8] = b"ed25519_heapless import mask";
    const BLOCK: usize = 64;

    /// The masks of one blinded signature or import: a SHA-512 of `parts`,
    /// the first of which is a domain, expanded with SHA-512 in counter mode
    /// and handed out in the order they are asked for.
    struct Expanded {
        octets: Zeroizing<[u8; 2 * BLOCK]>,
        used: usize,
    }

    impl Expanded {
        fn new(parts: &[&[u8]]) -> Self {
            let seed = sha512(parts);
            let mut octets = Zeroizing::new([0; 2 * BLOCK]);
            for (counter, block) in (0u8..).zip(octets.as_chunks_mut::<BLOCK>().0) {
                *block = *sha512(&[&[counter], &seed[..]]);
            }
            Self { octets, used: 0 }
        }
    }

    /// More was drawn than one expansion holds.
    #[derive(Debug)]
    struct Exhausted;

    impl core::fmt::Display for Exhausted {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("entropy expansion exhausted")
        }
    }

    impl core::error::Error for Exhausted {}

    impl TryRng for Expanded {
        type Error = Exhausted;

        fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
            let mut word = [0; 4];
            self.try_fill_bytes(&mut word)?;
            Ok(u32::from_le_bytes(word))
        }

        fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
            let mut word = [0; 8];
            self.try_fill_bytes(&mut word)?;
            Ok(u64::from_le_bytes(word))
        }

        /// A signature draws 68 of the 128 octets and an import 36. A
        /// request past the end fails and leaves `out` zero, so a caller
        /// that draws more fails with [`ErrorKind::Backend`] and never uses a
        /// zero mask.
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Exhausted> {
            out.zeroize();
            let from = self
                .octets
                .get(self.used..)
                .and_then(|rest| rest.get(..out.len()))
                .ok_or(Exhausted)?;
            out.copy_from_slice(from);
            self.used += out.len();
            Ok(())
        }
    }

    impl TryCryptoRng for Expanded {}

    fn sign_error(error: SignError) -> ErrorKind {
        match error {
            SignError::FieldSetup(_) => ErrorKind::Unsupported,
            SignError::Rng => ErrorKind::Backend,
        }
    }

    /// A carrier for verification. Its personality selects the field:
    /// `Nct` gives the variable-time field, `Ct` the constant-time one.
    pub trait VerifyCarrier: Sized {
        #[doc(hidden)]
        type Field: VerifyField<Self>;
        #[doc(hidden)]
        fn field() -> Result<Self::Field, CurveSetupError>;
    }

    #[doc(hidden)]
    pub trait FieldOf<T> {
        type Field: VerifyField<T>;
        fn field() -> Result<Self::Field, CurveSetupError>;
    }

    impl<T> FieldOf<T> for Nct
    where
        T: UnsignedModularInt + Copy + modmath::WideMul + modmath::CiosMontMul + modmath::NonCt,
        for<'a> &'a T:
            const_num_traits::WrappingAdd<Output = T> + const_num_traits::WrappingSub<Output = T>,
    {
        type Field = Curve25519Field<T>;

        fn field() -> Result<Self::Field, CurveSetupError> {
            Curve25519Field::curve25519()
        }
    }

    impl<T> FieldOf<T> for Ct
    where
        T: UnsignedModularInt
            + Copy
            + PartialEq
            + modmath::WideMul
            + modmath::CiosMontMulCt
            + const_num_traits::CtIsZero
            + subtle::ConditionallySelectable
            + subtle::ConstantTimeLess,
        for<'a> &'a T:
            const_num_traits::WrappingAdd<Output = T> + const_num_traits::WrappingSub<Output = T>,
    {
        type Field = Curve25519FieldCt<T>;

        fn field() -> Result<Self::Field, CurveSetupError> {
            Curve25519FieldCt::curve25519()
        }
    }

    impl<T> VerifyCarrier for T
    where
        T: HasPersonality,
        T::P: FieldOf<T>,
    {
        type Field = <T::P as FieldOf<T>>::Field;

        fn field() -> Result<Self::Field, CurveSetupError> {
            <T::P as FieldOf<T>>::field()
        }
    }

    /// Applies this crate's RFC 8032 §5.1.7 checks: a non-canonical `S`, or
    /// a key or `R` that does not decode, gives [`VerifyError::Invalid`].
    impl<Tv, Tct, H> Verify<Ed25519> for Soft<Tv, Tct, H>
    where
        Tv: VerifyCarrier + VerifyBackend,
        for<'a> &'a Tv: core::ops::BitAnd<Output = Tv>
            + const_num_traits::WrappingAdd<Output = Tv>
            + const_num_traits::WrappingSub<Output = Tv>,
    {
        fn verify(
            &mut self,
            input: &[u8],
            public_key: &[u8; 32],
            signature: &[u8; 64],
        ) -> Result<(), VerifyError<ErrorKind>> {
            let field = Tv::field().map_err(unsupported)?;
            if verify_with_field(&field, *public_key, input, *signature) {
                Ok(())
            } else {
                Err(VerifyError::Invalid)
            }
        }
    }

    impl<Tv, Tct, H> Soft<Tv, Tct, H>
    where
        Tct: SignBackend,
        H: Hardening,
        for<'a> &'a Tct: const_num_traits::WrappingAdd<Output = Tct>
            + const_num_traits::WrappingSub<Output = Tct>
            + const_num_traits::ToBytes<Bytes = <Tct as const_num_traits::ToBytes>::Bytes>,
        <Tct as const_num_traits::ToBytes>::Bytes: Zeroize,
    {
        /// Takes the RFC 8032 seed and computes the public key. A
        /// [`Blinded`](super::Blinded) machine masks `a·G` with `entropy`,
        /// which must be fresh as for [`Sign::sign`]; an unblinded one
        /// ignores it.
        pub fn import_signing_key(
            &mut self,
            seed: &[u8; 32],
            entropy: &[u8; 32],
        ) -> Result<SigningKey<Ed25519, crate::SigningKey<Tct>>, ErrorKind> {
            if H::BLIND {
                let mut masks = Expanded::new(&[IMPORT_DOMAIN, entropy]);
                crate::SigningKey::from_seed_blinded(&mut masks, seed)
            } else {
                crate::SigningKey::from_seed(seed)
            }
            .map(SigningKey::new)
            .map_err(sign_error)
        }
    }

    impl<Tv, Tct, H> SignParams<Ed25519> for Soft<Tv, Tct, H> {
        type SigningKey = crate::SigningKey<Tct>;
    }

    impl<Tv, Tct, H> Sign<Ed25519> for Soft<Tv, Tct, H>
    where
        Tct: SignBackend,
        H: Hardening,
        for<'a> &'a Tct: const_num_traits::WrappingAdd<Output = Tct>
            + const_num_traits::WrappingSub<Output = Tct>
            + const_num_traits::ToBytes<Bytes = <Tct as const_num_traits::ToBytes>::Bytes>,
        <Tct as const_num_traits::ToBytes>::Bytes: Zeroize,
    {
        fn public_key(
            &mut self,
            key: &SigningKey<Ed25519, crate::SigningKey<Tct>>,
            out: &mut [u8; 32],
        ) -> Result<(), ErrorKind> {
            *out = key.as_inner().public_key();
            Ok(())
        }

        /// Signs as RFC 8032 does, so the signature does not depend on
        /// `entropy`. An unblinded machine ignores `entropy`; a blinded one
        /// masks `r·G` and `k·a` with it. `signature` is zero after any
        /// error.
        fn sign(
            &mut self,
            key: &SigningKey<Ed25519, crate::SigningKey<Tct>>,
            input: &[u8],
            entropy: &[u8; 32],
            signature: &mut [u8; 64],
        ) -> Result<(), ErrorKind> {
            signature.zeroize();
            let key = key.as_inner();
            *signature = if H::BLIND {
                let public = key.public_key();
                let mut masks = Expanded::new(&[SIGN_DOMAIN, entropy, &public, input]);
                sign_masked(&mut masks, key, input, Nonce::Rfc8032)
            } else {
                sign(key, input)
            }
            .map_err(sign_error)?;
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use rand_core::TryRng;

        use super::{Expanded, IMPORT_DOMAIN, SIGN_DOMAIN};

        #[test]
        fn the_expansion_follows_every_part() {
            let draw = |parts: &[&[u8]]| {
                let mut out = [0; 128];
                Expanded::new(parts).try_fill_bytes(&mut out).unwrap();
                out
            };
            let one = draw(&[SIGN_DOMAIN, &[7; 32], b"m"]);
            assert_eq!(one, draw(&[SIGN_DOMAIN, &[7; 32], b"m"]));
            assert_ne!(one[..64], one[64..]);
            for other in [
                draw(&[SIGN_DOMAIN, &[8; 32], b"m"]),
                draw(&[SIGN_DOMAIN, &[7; 32], b"n"]),
                draw(&[IMPORT_DOMAIN, &[7; 32], b"m"]),
            ] {
                assert_ne!(one, other);
            }
        }

        #[test]
        fn an_overdraw_fails_and_leaves_zeros() {
            let mut stream = Expanded::new(&[SIGN_DOMAIN, &[7; 32]]);
            stream.try_fill_bytes(&mut [0; 100]).unwrap();
            let mut out = [0xaa; 29];
            assert!(stream.try_fill_bytes(&mut out).is_err());
            assert_eq!(out, [0; 29]);
            stream.try_fill_bytes(&mut [0; 28]).unwrap();
            assert!(stream.try_next_u32().is_err());
        }
    }
}

impl<Tv, T, H: Hardening> KxParams<X25519> for Soft<Tv, T, H> {
    type Secret = SoftSecret<H>;
}

impl<Tv, T, H> KeyExchange<X25519> for Soft<Tv, T, H>
where
    T: X25519Backend,
    H: Hardening,
    for<'a> &'a T: const_num_traits::WrappingAdd<Output = T>
        + const_num_traits::WrappingSub<Output = T>
        + const_num_traits::ToBytes<Bytes = <T as const_num_traits::ToBytes>::Bytes>,
    <T as const_num_traits::ToBytes>::Bytes: Zeroize,
{
    /// The entropy is the scalar, clamped as RFC 7748 §5 requires, so every
    /// value is accepted.
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 32],
    ) -> Result<Secret<X25519, SoftSecret<H>>, ErrorKind> {
        public.zeroize();
        let scalar = Zeroizing::new(*entropy);
        let (generate, agree) = H::Masks::derive(entropy);
        *public = ladder::<T, H>(&scalar, &BASE_U_BYTES, &generate)?;
        Ok(Secret::new(SoftSecret {
            scalar,
            masks: agree,
        }))
    }

    /// A peer of low order gives the all-zero result and is rejected with
    /// [`ErrorKind::InvalidInput`]. `shared` is zero after any error.
    fn agree(
        &mut self,
        secret: Secret<X25519, SoftSecret<H>>,
        peer: &[u8; 32],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        shared.zeroize();
        let secret = secret.into_inner();
        let result = Zeroizing::new(ladder::<T, H>(&secret.scalar, peer, &secret.masks)?);
        if bool::from(result.ct_eq(&[0; 32])) {
            return Err(ErrorKind::InvalidInput);
        }
        *shared = *result;
        Ok(())
    }
}
