//! A circom circuit ready to prove: its proving key and its witness graph.

use ark_bn254::{Bn254, Fr};
use ark_ec::AffineRepr as _;
use ark_ff::{BigInteger as _, PrimeField as _, UniformRand as _};
use ark_groth16::{Groth16, PreparedVerifyingKey, ProvingKey, prepare_verifying_key};
use ark_relations::r1cs::ConstraintMatrices;
use rand_core::OsRng;

use super::reduction::CircomReduction;
use super::witness::{Graph, GraphError};
use super::zkey::{self, ZkeyError};

/// Why a circuit could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// The proving key could not be read.
    #[error("the proving key could not be read")]
    ProvingKey(#[source] ZkeyError),
    /// The witness graph could not be read.
    #[error("the witness graph could not be read")]
    Graph(#[source] GraphError),
    /// The proving key is for another circuit than the witness graph.
    #[error("the proving key is for another circuit")]
    OtherCircuit,
    /// The proving key's SHA-256 is not the one it was loaded under.
    #[error("the proving key is not the one named")]
    OtherKey,
}

/// Why a proof could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProveError {
    /// The identity, or its leaf, is not in the group.
    #[error("the identity is not a member of the group")]
    NotAMember,
    /// The subscription's term does not cover the window, so the circuit
    /// would refuse it.
    #[error("the subscription's term does not cover the window")]
    OutsideTerm,
    /// The group is deeper than the circuit's tree.
    #[error("the group is deeper than the circuit's tree")]
    TooDeep,
    /// The witness could not be computed.
    #[error("the witness could not be computed")]
    Witness(#[source] GraphError),
    /// The proving system failed.
    #[error("the proof could not be made: {0}")]
    Proving(String),
    /// The proof did not verify under the circuit's own key, so the Control
    /// Plane would refuse it too.
    #[error("the proof does not verify; it was not returned")]
    SelfCheck,
}

/// A circuit's proving key, verifying key, constraints and witness graph.
pub(crate) struct Circuit {
    graph: Graph,
    proving_key: ProvingKey<Bn254>,
    verifying_key: PreparedVerifyingKey<Bn254>,
    matrices: ConstraintMatrices<Fr>,
}

/// A checked proof and the public signals it was made for.
pub(crate) struct Proven {
    /// The Groth16 proof as eight 32-byte big-endian coordinates, in the
    /// order Ethereum's pairing precompile takes them: `A.x, A.y`, then `B`
    /// with each Fq2 pair high coefficient first, then `C.x, C.y`.
    pub(crate) points: [[u8; 32]; 8],
    /// The public signals in the circuit's order: its outputs, then its
    /// public inputs.
    pub(crate) public: Vec<Fr>,
}

impl Circuit {
    /// Loads a circuit from a snarkjs zkey and a circom-witnesscalc graph of
    /// the same circuit.
    pub(crate) fn load(zkey: &[u8], graph: &[u8]) -> Result<Self, LoadError> {
        let graph = Graph::parse(graph).map_err(LoadError::Graph)?;
        let (proving_key, matrices) = zkey::read(zkey).map_err(LoadError::ProvingKey)?;
        if graph.witness_len() != matrices.num_instance_variables + matrices.num_witness_variables {
            return Err(LoadError::OtherCircuit);
        }
        let verifying_key = prepare_verifying_key(&proving_key.vk);
        Ok(Self {
            graph,
            proving_key,
            verifying_key,
            matrices,
        })
    }

    /// The number of constraints, for `Debug`.
    pub(crate) fn constraints(&self) -> usize {
        self.matrices.num_constraints
    }

    /// Proves the circuit for these named inputs, and checks the proof.
    ///
    /// This takes tens of milliseconds of CPU time.
    pub(crate) fn prove(&self, inputs: &[(&'static str, &[Fr])]) -> Result<Proven, ProveError> {
        let witness = self.graph.witness(inputs).map_err(ProveError::Witness)?;

        // Groth16's blinding factors: fresh for every proof, so no two link.
        let blind_r = Fr::rand(&mut OsRng);
        let blind_s = Fr::rand(&mut OsRng);
        let proof = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
            &self.proving_key,
            blind_r,
            blind_s,
            &self.matrices,
            self.matrices.num_instance_variables,
            self.matrices.num_constraints,
            &witness,
        )
        .map_err(|e| ProveError::Proving(e.to_string()))?;

        let public = witness[1..self.matrices.num_instance_variables].to_vec();
        let verified =
            Groth16::<Bn254>::verify_proof(&self.verifying_key, &proof, &public).unwrap_or(false);
        if !verified {
            return Err(ProveError::SelfCheck);
        }

        let (ax, ay) = proof.a.xy().unwrap_or_default();
        let (bx, by) = proof.b.xy().unwrap_or_default();
        let (cx, cy) = proof.c.xy().unwrap_or_default();
        let points = [ax, ay, bx.c1, bx.c0, by.c1, by.c0, cx, cy].map(|p| {
            let mut out = [0; 32];
            out.copy_from_slice(&p.into_bigint().to_bytes_be());
            out
        });
        Ok(Proven { points, public })
    }
}
