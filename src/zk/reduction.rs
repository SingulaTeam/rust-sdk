//! The witness reduction snarkjs keys are made for.

use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{R1CSToQAP, evaluate_constraint};
use ark_poly::EvaluationDomain;
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, SynthesisError};

/// The reduction from R1CS to a QAP witness that snarkjs's proving keys
/// expect.
///
/// arkworks computes the coefficients of H as (A·B − C)/Z over the
/// evaluation domain. A snarkjs key instead holds the H bases in Lagrange
/// form over the coset of a domain twice as large, so the prover gives it
/// (A·B − C) evaluated on that coset: interpolate A, B and C over the domain,
/// shift them onto the coset, and multiply there. Proving with arkworks'
/// own reduction against a snarkjs key gives proofs that do not verify.
///
/// Only proving goes through it: keys come from snarkjs, so the two methods
/// of key generation refuse.
pub(crate) struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        _: ConstraintSystemRef<F>,
        _: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        Err(SynthesisError::MissingCS)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let domain =
            D::new(num_constraints + num_inputs).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let size = domain.size();

        let mut a = vec![F::ZERO; size];
        let mut b = vec![F::ZERO; size];
        for (i, (at, bt)) in matrices
            .a
            .iter()
            .zip(&matrices.b)
            .enumerate()
            .take(num_constraints)
        {
            a[i] = evaluate_constraint(at, full_assignment);
            b[i] = evaluate_constraint(bt, full_assignment);
        }
        // The constraints `1 · xᵢ` that keep the public inputs independent.
        a[num_constraints..num_constraints + num_inputs]
            .copy_from_slice(&full_assignment[..num_inputs]);
        // C = A·B on the constraints; the input rows are A's alone.
        let mut c = vec![F::ZERO; size];
        for ((c, a), b) in c.iter_mut().zip(&a).zip(&b).take(num_constraints) {
            *c = *a * b;
        }

        // The generator of the coset: the first power of the doubled
        // domain's root of unity.
        let shift = D::new(2 * size)
            .ok_or(SynthesisError::PolynomialDegreeTooLarge)?
            .element(1);
        for evaluations in [&mut a, &mut b, &mut c] {
            domain.ifft_in_place(evaluations);
            D::distribute_powers_and_mul_by_const(evaluations, shift, F::ONE);
            domain.fft_in_place(evaluations);
        }

        let mut h = domain.mul_polynomials_in_evaluation_domain(&a, &b);
        for (h, c) in h.iter_mut().zip(c) {
            *h -= c;
        }
        Ok(h)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        _: usize,
        _: F,
        _: F,
        _: F,
    ) -> Result<Vec<F>, SynthesisError> {
        Err(SynthesisError::MissingCS)
    }
}
