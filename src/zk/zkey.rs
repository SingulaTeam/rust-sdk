//! Reading a snarkjs proving key.
//!
//! A zkey file is a header and numbered sections:
//!
//! ```text
//! "zkey" ‖ u32 version ‖ u32 sections ‖ { u32 id ‖ u64 length ‖ body }*
//!
//! 1  header         u32 protocol, 1 for Groth16
//! 2  Groth16 header u32 n8q ‖ q ‖ u32 n8r ‖ r ‖ u32 vars ‖ u32 public ‖ u32 domain
//!                   ‖ α₁ ‖ β₁ ‖ β₂ ‖ γ₂ ‖ δ₁ ‖ δ₂
//! 3  IC             public + 1 points in G1
//! 4  coefficients   u32 count ‖ { u32 matrix ‖ u32 constraint ‖ u32 signal ‖ value }*
//! 5  A              vars points in G1
//! 6  B              vars points in G1
//! 7  B              vars points in G2
//! 8  C              vars − public − 1 points in G1
//! 9  H              domain points in G1
//! ```
//!
//! All integers are little-endian. Coordinates are in Montgomery form, a
//! point at infinity is all zeros, and a G2 coordinate is its real part
//! first. Coefficients are in Montgomery form twice over: the value times R².
//!
//! Points are not checked to lie on their curves: a key is trusted by its
//! SHA-256, which the bundled key's tests and the chain's `provingKeyHash`
//! fix, and every proof is checked before it leaves the prover. What *is*
//! checked is everything that could make reading go wrong: lengths, counts,
//! indices, the curve's moduli, and that every coordinate is below its
//! modulus.

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInt, BigInteger as _, Fp, MontBackend, MontConfig, PrimeField as _, Zero as _};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;

/// Why a proving key could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ZkeyError {
    /// The bytes are not a Groth16 zkey file over BN254, or are cut short.
    #[error("the proving key is malformed: {0}")]
    Malformed(&'static str),
}

const MAGIC: &[u8] = b"zkey";
const GROTH16: u32 = 1;
/// Bytes in one coordinate, of either field.
const N8: usize = 32;

/// The proving key in a zkey file, and the circuit's constraints, as the
/// prover takes them.
pub(crate) fn read(bytes: &[u8]) -> Result<(ProvingKey<Bn254>, ConstraintMatrices<Fr>), ZkeyError> {
    let sections = Sections::parse(bytes)?;

    let mut header = sections.get(1)?;
    if header.u32()? != GROTH16 {
        return Err(ZkeyError::Malformed("not a Groth16 key"));
    }

    let mut groth = sections.get(2)?;
    if groth.u32()? != 32 || groth.take(N8)? != Fq::MODULUS.to_bytes_le().as_slice() {
        return Err(ZkeyError::Malformed("not a key over BN254"));
    }
    if groth.u32()? != 32 || groth.take(N8)? != Fr::MODULUS.to_bytes_le().as_slice() {
        return Err(ZkeyError::Malformed("not a key over BN254"));
    }
    let vars = groth.count()?;
    let public = groth.count()?;
    let domain = groth.count()?;
    if public >= vars || !domain.is_power_of_two() {
        return Err(ZkeyError::Malformed("header counts"));
    }
    let alpha_g1 = groth.g1()?;
    let beta_g1 = groth.g1()?;
    let beta_g2 = groth.g2()?;
    let gamma_g2 = groth.g2()?;
    let delta_g1 = groth.g1()?;
    let delta_g2 = groth.g2()?;

    let proving_key = ProvingKey {
        vk: VerifyingKey {
            alpha_g1,
            beta_g2,
            gamma_g2,
            delta_g2,
            gamma_abc_g1: sections.get(3)?.g1s(public + 1)?,
        },
        beta_g1,
        delta_g1,
        a_query: sections.get(5)?.g1s(vars)?,
        b_g1_query: sections.get(6)?.g1s(vars)?,
        b_g2_query: sections.get(7)?.g2s(vars)?,
        h_query: sections.get(9)?.g1s(domain)?,
        l_query: sections.get(8)?.g1s(vars - public - 1)?,
    };
    let matrices = matrices(sections.get(4)?, vars, public, domain)?;
    Ok((proving_key, matrices))
}

/// The A and B matrices from the coefficients section. C is not needed:
/// the reduction computes it as A·B.
fn matrices(
    mut section: Reader<'_>,
    vars: usize,
    public: usize,
    domain: usize,
) -> Result<ConstraintMatrices<Fr>, ZkeyError> {
    let count = section.count()?;
    let mut rows: [Vec<Vec<(Fr, usize)>>; 2] = [vec![Vec::new(); domain], vec![Vec::new(); domain]];
    let mut last = 0;
    for _ in 0..count {
        let matrix = section.count()?;
        let constraint = section.count()?;
        let signal = section.count()?;
        let value = section.coefficient()?;
        let row = rows
            .get_mut(matrix)
            .and_then(|m| m.get_mut(constraint))
            .ok_or(ZkeyError::Malformed("coefficient out of range"))?;
        if signal >= vars {
            return Err(ZkeyError::Malformed("coefficient out of range"));
        }
        row.push((value, signal));
        last = last.max(constraint);
    }

    // snarkjs ends A with one constraint per public input and the constant
    // one, `1 · xᵢ`; the reduction adds those itself, so they go.
    let constraints = last
        .checked_sub(public)
        .ok_or(ZkeyError::Malformed("too few constraints"))?;
    let [mut a, mut b] = rows;
    a.truncate(constraints);
    b.truncate(constraints);
    Ok(ConstraintMatrices {
        // The constant one and the public signals; the rest is private.
        num_instance_variables: public + 1,
        num_witness_variables: vars - public - 1,
        num_constraints: constraints,
        a_num_non_zero: a.iter().map(Vec::len).sum(),
        b_num_non_zero: b.iter().map(Vec::len).sum(),
        c_num_non_zero: 0,
        a,
        b,
        c: Vec::new(),
    })
}

/// Where each section's body lies.
struct Sections<'a> {
    bodies: Vec<(u32, &'a [u8])>,
}

impl<'a> Sections<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, ZkeyError> {
        let mut r = Reader(bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(ZkeyError::Malformed("bad magic"));
        }
        let _version = r.u32()?;
        let count = r.u32()?;
        let mut bodies = Vec::new();
        for _ in 0..count {
            let id = r.u32()?;
            let len = usize::try_from(r.u64()?).map_err(|_| ZkeyError::Malformed("truncated"))?;
            bodies.push((id, r.take(len)?));
        }
        Ok(Self { bodies })
    }

    /// The section's body; a file has each section once.
    fn get(&self, id: u32) -> Result<Reader<'a>, ZkeyError> {
        let mut found = self.bodies.iter().filter(|(i, _)| *i == id);
        match (found.next(), found.next()) {
            (Some(&(_, body)), None) => Ok(Reader(body)),
            (None, _) => Err(ZkeyError::Malformed("a section is missing")),
            (Some(_), Some(_)) => Err(ZkeyError::Malformed("a section is repeated")),
        }
    }
}

/// A cursor over little-endian fields.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ZkeyError> {
        if self.0.len() < n {
            return Err(ZkeyError::Malformed("truncated"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ZkeyError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, ZkeyError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, ZkeyError> {
        self.array().map(u64::from_le_bytes)
    }

    fn count(&mut self) -> Result<usize, ZkeyError> {
        usize::try_from(self.u32()?).map_err(|_| ZkeyError::Malformed("count"))
    }

    /// A field element as it is held in memory: Montgomery form, which is
    /// how the file stores it too.
    fn montgomery<C: MontConfig<4>>(&mut self) -> Result<Fp<MontBackend<C, 4>, 4>, ZkeyError> {
        let bytes: [u8; N8] = self.array()?;
        let mut limbs = [0u64; 4];
        for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks_exact(8)) {
            let mut word = [0; 8];
            word.copy_from_slice(chunk);
            *limb = u64::from_le_bytes(word);
        }
        let repr = BigInt(limbs);
        if repr >= C::MODULUS {
            return Err(ZkeyError::Malformed("a value is not below its modulus"));
        }
        Ok(Fp::new_unchecked(repr))
    }

    fn coefficient(&mut self) -> Result<Fr, ZkeyError> {
        // Stored as value · R², read as value · R: once more removes the R.
        let once: Fr = self.montgomery()?;
        Ok(Fr::new_unchecked(once.into_bigint()))
    }

    fn g1(&mut self) -> Result<G1Affine, ZkeyError> {
        let x: Fq = self.montgomery()?;
        let y: Fq = self.montgomery()?;
        Ok(if x.is_zero() && y.is_zero() {
            G1Affine::identity()
        } else {
            G1Affine::new_unchecked(x, y)
        })
    }

    fn g2(&mut self) -> Result<G2Affine, ZkeyError> {
        let x = Fq2::new(self.montgomery()?, self.montgomery()?);
        let y = Fq2::new(self.montgomery()?, self.montgomery()?);
        Ok(if x.is_zero() && y.is_zero() {
            G2Affine::identity()
        } else {
            G2Affine::new_unchecked(x, y)
        })
    }

    fn g1s(&mut self, n: usize) -> Result<Vec<G1Affine>, ZkeyError> {
        (0..n).map(|_| self.g1()).collect()
    }

    fn g2s(&mut self, n: usize) -> Result<Vec<G2Affine>, ZkeyError> {
        (0..n).map(|_| self.g2()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_not_a_zkey() {
        assert_eq!(
            read(b"not a zkey").err(),
            Some(ZkeyError::Malformed("bad magic"))
        );
        assert_eq!(
            read(b"zkey\x01\0\0\0\x01\0\0\0\x01\0\0\0\xff\0\0\0\0\0\0\0").err(),
            Some(ZkeyError::Malformed("truncated"))
        );
        assert_eq!(
            read(b"zkey\x01\0\0\0\0\0\0\0").err(),
            Some(ZkeyError::Malformed("a section is missing"))
        );
    }

    #[test]
    fn reads_montgomery_form() {
        // 1 in Montgomery form is R mod p.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&Fq::R.to_bytes_le());
        let one: Fq = Reader(&bytes).montgomery().expect("below the modulus");
        assert_eq!(one, Fq::from(1u8));

        // A coefficient of 1 is stored as R² mod p.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&Fr::R2.to_bytes_le());
        assert_eq!(Reader(&bytes).coefficient(), Ok(Fr::from(1u8)));

        let modulus = Fq::MODULUS.to_bytes_le();
        let read: Result<Fq, _> = Reader(&modulus).montgomery();
        assert_eq!(
            read,
            Err(ZkeyError::Malformed("a value is not below its modulus"))
        );
    }
}
