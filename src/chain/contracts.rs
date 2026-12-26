//! The contract interfaces this crate reads, as Solidity declares them.
//!
//! Only the view functions a client needs; see `arbitrum/contracts` for the
//! full contracts.

alloy_sol_types::sol! {
    interface ISingulaProtocol {
        struct Snapshot {
            uint256 chainId;
            uint256 currentEpoch;
            uint256 epochZeroStart;
            uint256 epochDuration;
            address starRegistry;
            address subscriberRegistry;
            address voucherKeyRegistry;
            address cpEndpointRegistry;
            address subscriptionNft;
            address epochAttestations;
            address rewardDistributor;
            address echoToken;
            address usdcToken;
            address gasStation;
        }

        function snapshot() external view returns (Snapshot memory);
        function contractFor(bytes32 name) external view returns (address);
        function param(bytes32 name) external view returns (uint256);
    }

    /// The participant functions of `ProtocolGovernor`, which a wallet signs
    /// and a Control Plane relays through `act`.
    interface IProtocolGovernor {
        function proposeAsStar(uint256 starId, bytes32 key, uint256 value, string title, string text) external returns (uint256);
        function proposeAsSubscriber(bytes32 key, uint256 value, string title, string text) external returns (uint256);
        function voteAsStar(uint256 id, uint256[] starIds, uint256 choice, string reason) external;
        function voteAsSubscriber(uint256 id, uint256 choice, string reason) external;
        function argueAsStar(uint256 id, uint256 starId, uint256 replyTo, string text) external;
        function argueAsSubscriber(uint256 id, uint256 replyTo, string text) external;
    }

    interface IStarRegistry {
        struct StarInfo {
            address owner;
            address signer;
            uint8 role;
            uint64 registerEpoch;
        }

        function getStar(uint256 starId) external view returns (StarInfo memory);
        function getStarIdBySigner(address signer) external view returns (uint256);

        // The three events that change who is a Control Plane, and with
        // which key: part of the settlement's history. `Role` is an enum, an
        // uint8 in the ABI.
        event StarRegistered(uint256 indexed starId, address indexed owner, address signer);
        event RoleForced(uint256 indexed starId, uint8 oldRole, uint8 newRole, bool withSlashing);
        event SignerUpdated(uint256 indexed starId, address indexed oldSigner, address indexed newSigner);
    }

    interface ICPEndpointRegistry {
        function getEndpoint(uint256 starId) external view returns (
            string memory host, uint16 port, uint64 updatedAt, bool active
        );
        function getActiveEndpoints() external view returns (
            uint256[] memory starIds, string[] memory hosts, uint16[] memory ports, uint64[] memory updatedAts
        );
        function getRealityKey(uint256 starId) external view returns (bytes32);
    }

    /// Runs many calls in one; see `batch`.
    interface IMulticall3 {
        struct Call3 {
            address target;
            bool allowFailure;
            bytes callData;
        }
        struct Result {
            bool success;
            bytes returnData;
        }

        function aggregate3(Call3[] calldata calls) external payable returns (Result[] memory returnData);
    }

    /// EIP-5267, which every `OpenZeppelin` v5 `EIP712` contract implements.
    interface IEip712 {
        function eip712Domain() external view returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        );
        function nonces(address owner) external view returns (uint256);
    }

    interface IErc20 {
        function balanceOf(address owner) external view returns (uint256);
    }

    /// A test network's stand-in for USDC, which anyone may mint.
    interface ITestToken {
        function mint(address to, uint256 amount) external;
    }

    interface IGasStation {
        function nonces(address signer) external view returns (uint256);
        function gasFee(bytes32 op, uint256 k) external view returns (uint256);
        function relayClient(address signer, address target, bytes calldata data, uint256 deadline, bytes calldata signature)
            external returns (bytes memory);
    }

    interface ISubscriberRegistry {
        function totalCommitments() external view returns (uint256);
        function commitmentsOf(uint256 tokenId) external view returns (uint256[] memory registered, uint256[] memory indices);
        function commitmentsSlice(uint256 start, uint256 count) external view returns (uint256[] memory);
        function circuitVersion() external view returns (string memory);

        event Registered(uint256 indexed index, uint256 indexed tokenId, uint256 commitment);
    }

    interface ISubscriptionNFT {
        function balanceOf(address owner) external view returns (uint256);
        function tokenOfOwnerByIndex(address owner, uint256 index) external view returns (uint256);
        function expiresAt(uint256 tokenId) external view returns (uint256);
        function activatedAt(uint256 tokenId) external view returns (uint256);
        function isTokenActive(uint256 tokenId) external view returns (bool);
        function slotsOf(uint256 tokenId) external view returns (uint8);
        function slotsNow(address holder) external view returns (uint8);
        function mintNonces(address wallet) external view returns (uint256);
        function unactivatedCount(address wallet) external view returns (uint256);
        function priceUSDC() external view returns (uint256);
        function mintCost(uint8 slots) external view returns (uint256);
        function priceEcho() external view returns (uint256);
        function echoDiscount() external view returns (uint256);
        function echoMintingEnabled() external view returns (bool);
        function mintWithPermit(
            address wallet, bool payWithEcho, uint8 slots, uint256 maxCost, uint256 mintDeadline, bytes calldata mintSig,
            uint256 permitDeadline, uint8 permitV, bytes32 permitR, bytes32 permitS
        ) external returns (uint256);
        function addSlotsCost(uint256 tokenId, uint8 extra) external view returns (uint256);
        function addSlotsWithPermit(
            address wallet, uint256 tokenId, uint8 extra, uint256[] calldata commitments, uint256 maxCost,
            uint256 deadline, bytes calldata sig, uint256 permitDeadline, uint8 permitV, bytes32 permitR, bytes32 permitS
        ) external;
        function activateWithSignature(
            address wallet, uint256 tokenId, uint256[] calldata commitments, uint256 deadline, bytes calldata signature
        ) external;
        function serviceStart(uint256 tokenId) external view returns (uint256);
        function SUBSCRIPTION_DURATION() external view returns (uint64);
        function clock() external view returns (address);

        // The Orbit events of the settlement's history.
        event SubscriptionMinted(address indexed recipient, uint256 indexed tokenId, bool payWithEcho, uint8 slots);
        event SlotsAdded(uint256 indexed tokenId, uint8 extra, uint8 slots, uint256 cost);
        event SubscriptionActivated(uint256 indexed tokenId, address indexed holder, uint256 activatedAt, uint256 expiresAt);
    }

    /// The registry of direct settlement: a tree of leaves that carry each
    /// slot's identity and term.
    interface ISubscriberRegistryV2 {
        function root() external view returns (uint256);
        function totalLeaves() external view returns (uint256);
        function leavesSlice(uint256 start, uint256 count) external view returns (uint256[] memory);

        event Registered(
            uint256 indexed index, uint256 indexed tokenId, uint256 commitment, uint256 start, uint256 end,
            uint256 leaf, uint256 root
        );
    }

    /// The clock Orbits' terms run on, which a pause stops.
    interface IServiceClock {
        function serviceTimeAt(uint256 t) external view returns (uint256);

        error TimeInFuture();

        event Paused(address indexed by, uint256 endsAt);
        event Unpaused(address indexed by);
    }

    /// The journal's settlement contract, as far as it hands windows over to
    /// direct settlement.
    interface IJournalSettlement {
        function direct() external view returns (address);
        function switchWindow() external view returns (uint64);
    }

    /// Direct settlement: the contracts it checks rights against.
    interface IDirectSettlement {
        function subscribers() external view returns (address);
        function clock() external view returns (address);
        function verifiers() external view returns (address);
    }

    /// Which verifier checks each window's rights.
    interface IRightVerifiers {
        function verifierAt(uint64 w) external view returns (address);
    }

    /// A `SingulaRight` verifier, and the proving key it pairs with.
    interface ISingulaRightVerifier {
        function provingKeyHash() external view returns (bytes32);
    }
}
