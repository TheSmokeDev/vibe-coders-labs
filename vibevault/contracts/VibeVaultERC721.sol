// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";

/**
 * @title VibeVaultERC721
 * @notice Open-source cross-chain 1:1 burnAndClaim ERC-721 protocol bridging
 *         EVM liquidity (Base 8453, Robinhood Chain 4663, Ethereum Mainnet 1)
 *         directly to Bitcoin L1 Ordinals with zero IPFS and zero middleman fees.
 * @dev Security guarantees (v2):
 *      1. Every tokenId is permanently bound 1:1 to a canonical Bitcoin inscriptionId
 *         (<64-lowercase-hex>i<u32>, no leading zeros) up to immutable maxSupply.
 *         Duplicate inscription bindings and re-minting burned tokenIds revert.
 *      2. On-chain metadata (tokenURI & contractURI) uses zero IPFS, rejects JSON
 *         injection bytes (quotes, backslashes, ASCII control bytes < 0x20, DEL 0x7f),
 *         and points directly to https://ordinals.com/content/<inscriptionId>.
 *      3. burnAndClaim() enforces strict owner-only authorization (msg.sender == ownerOf,
 *         blocking setApprovalForAll marketplace conduits and approved operators from
 *         irreversibly burning tokens), validates mainnet Bitcoin Taproot addresses
 *         (bc1p..., length 62, O(1) BIP-173/350 charset lookup, zero-padding, and full
 *         BIP-350 Bech32m checksum 0x2bc830a3), blocks self-claims back to the custody
 *         vault itself, burns FIRST (Checks-Effects-Interactions), records the immutable
 *         ClaimRecord, and emits ClaimRequested for the Bitcoin L1 PSBT relayer.
 *      4. Governance uses Ownable2Step to prevent accidental single-tx ownership loss.
 *      5. Once burned, ownerOf, transferFrom, and repeat burnAndClaim calls revert.
 */
contract VibeVaultERC721 is ERC721, Ownable2Step {
    /// @dev O(1) BIP-173/350 reverse lookup for ASCII digits '0'..'9' (0x30..0x39); 0xff = invalid.
    bytes32 private constant BECH32_DIGIT_REV =
        0x0fff0a1115141a1e0705ffffffffffffffffffffffffffffffffffffffffffff;

    /// @dev O(1) BIP-173/350 reverse lookup for ASCII lowercase 'a'..'z' (0x61..0x7a); 0xff = invalid.
    bytes32 private constant BECH32_ALPHA_REV =
        0x1dff180d19090817ff12161f1b13ff010003100b1c0c0e060402ffffffffffff;

    /// @dev BIP-350 Bech32m final polymod constant for SegWit v1+ (Taproot).
    uint32 private constant BECH32M_CONST = 0x2bc830a3;

    /// @dev secp256k1 field prime P = 2^256 - 2^32 - 977 (BIP-340 / BIP-341).
    uint256 private constant SECP256K1_P =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    /// @dev Square root exponent (P + 1) / 4 for Tonelli-Shanks on secp256k1 (P ≡ 3 mod 4).
    uint256 private constant SECP256K1_SQRT_EXP =
        0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBFFFFF0C;

    struct PairedOrdinal {
        string inscriptionId;
        string displayName;
        string tier;
    }

    struct ClaimRecord {
        address claimant;
        string btcTaprootAddress;
        string inscriptionId;
        uint256 timestamp;
    }

    /// @notice Publicly auditable Bitcoin Taproot custody vault holding the 1:1 Ordinals.
    /// @dev Set once in the constructor with no setter (effectively immutable on-chain).
    string public custodyVaultBtcAddress;

    /// @dev Precomputed keccak256 hash of custodyVaultBtcAddress for cheap self-claim rejection.
    bytes32 private immutable _custodyVaultBtcAddressHash;

    /// @notice Parent Bitcoin Ordinal inscription ID anchoring the provenance tree.
    /// @dev Set once in the constructor with no setter (effectively immutable on-chain).
    string public parentInscriptionId;

    /// @notice Hard immutable ceiling on total 1:1 paired passes this contract can ever mint.
    uint256 public immutable maxSupply;

    /// @notice Total number of 1:1 paired passes ever minted.
    uint256 public totalMinted;

    /// @notice Total number of passes permanently burned for Bitcoin L1 redemption.
    uint256 public totalBurned;

    /// @notice Permanent 1:1 mapping from EVM tokenId to its paired Bitcoin Ordinal metadata.
    mapping(uint256 tokenId => PairedOrdinal) public pairedOrdinals;

    /// @notice Tracks keccak256(bytes(inscriptionId)) to forbid duplicate inscription mints.
    mapping(bytes32 inscriptionHash => bool) public inscriptionBound;

    /// @notice Immutable on-chain receipt recorded upon burnAndClaim().
    mapping(uint256 tokenId => ClaimRecord) public claims;

    error InvalidTaprootAddress();
    error CannotClaimToCustodyVault();
    error InvalidInscriptionId();
    error InvalidMaxSupply();
    error MaxSupplyExceeded(uint256 maxSupply);
    error EmptyMetadataField();
    error UnsafeMetadataCharacters();
    error InscriptionAlreadyBound(bytes32 inscriptionHash);
    error TokenAlreadyBound(uint256 tokenId);
    error NotTokenOwner(address caller, uint256 tokenId);

    event PairedMinted(
        uint256 indexed tokenId,
        address indexed to,
        string inscriptionId,
        string displayName,
        string tier
    );

    event ClaimRequested(
        uint256 indexed tokenId,
        address indexed claimant,
        string inscriptionId,
        string btcTaprootAddress,
        uint256 timestamp
    );

    /**
     * @param name_ ERC-721 collection name (e.g., "VibeVault: Vibe Coders Genesis")
     * @param symbol_ ERC-721 collection symbol (e.g., "VVG")
     * @param custodyVaultBtcAddress_ Auditable Bitcoin mainnet Taproot vault address (bc1p...)
     * @param parentInscriptionId_ Canonical Bitcoin parent inscription ID (<64-hex>i<u32>)
     * @param maxSupply_ Immutable maximum total mint cap (e.g., 3000)
     * @param initialOwner Admin address authorized to mint paired wave passes
     */
    constructor(
        string memory name_,
        string memory symbol_,
        string memory custodyVaultBtcAddress_,
        string memory parentInscriptionId_,
        uint256 maxSupply_,
        address initialOwner
    ) ERC721(name_, symbol_) Ownable(initialOwner) {
        if (bytes(name_).length == 0 || bytes(symbol_).length == 0) {
            revert EmptyMetadataField();
        }
        _assertSafeJsonString(name_);
        _assertSafeJsonString(symbol_);

        if (!_isValidTaprootAddress(custodyVaultBtcAddress_)) {
            revert InvalidTaprootAddress();
        }
        if (!_isValidInscriptionId(parentInscriptionId_)) {
            revert InvalidInscriptionId();
        }
        if (maxSupply_ == 0) {
            revert InvalidMaxSupply();
        }

        custodyVaultBtcAddress = custodyVaultBtcAddress_;
        _custodyVaultBtcAddressHash = keccak256(bytes(custodyVaultBtcAddress_));
        parentInscriptionId = parentInscriptionId_;
        // Reserve parent provenance inscription so it can never be minted as a child pass.
        inscriptionBound[keccak256(bytes(parentInscriptionId_))] = true;
        maxSupply = maxSupply_;
    }

    /**
     * @notice Mint a new ERC-721 permanently paired 1:1 to a Bitcoin L1 Ordinal inscription.
     * @dev Owner-only. Enforces maxSupply, strict canonical inscriptionId syntax, duplicate
     *      binding guards, and emits PairedMinted before _safeMint (CEI ordering).
     * @param to Recipient EVM address
     * @param tokenId Unique EVM token ID
     * @param inscriptionId Canonical Bitcoin inscription ID (<64-lowercase-hex>i<u32>)
     * @param displayName Human-readable token name (e.g., "Vibe Coder #1263")
     * @param tier Collection wave or rarity tier label (e.g., "Genesis Wave 01")
     */
    function mintPaired(
        address to,
        uint256 tokenId,
        string calldata inscriptionId,
        string calldata displayName,
        string calldata tier
    ) external onlyOwner {
        if (totalMinted >= maxSupply) {
            revert MaxSupplyExceeded(maxSupply);
        }
        if (!_isValidInscriptionId(inscriptionId)) {
            revert InvalidInscriptionId();
        }
        if (bytes(displayName).length == 0 || bytes(tier).length == 0) {
            revert EmptyMetadataField();
        }

        _assertSafeJsonString(displayName);
        _assertSafeJsonString(tier);

        bytes32 inscriptionHash = keccak256(bytes(inscriptionId));
        if (inscriptionBound[inscriptionHash]) {
            revert InscriptionAlreadyBound(inscriptionHash);
        }
        if (bytes(pairedOrdinals[tokenId].inscriptionId).length != 0) {
            revert TokenAlreadyBound(tokenId);
        }

        inscriptionBound[inscriptionHash] = true;
        pairedOrdinals[tokenId] = PairedOrdinal({
            inscriptionId: inscriptionId,
            displayName: displayName,
            tier: tier
        });

        unchecked {
            totalMinted += 1;
        }

        // Emit PairedMinted before _safeMint so event ordering precedes any IERC721Receiver callback.
        emit PairedMinted(tokenId, to, inscriptionId, displayName, tier);

        _safeMint(to, tokenId);
    }

    /**
     * @notice Permanently burn this ERC-721 to claim its paired 1:1 Bitcoin L1 Ordinal.
     * @dev Enforces Checks-Effects-Interactions:
     *      1. Verifies token exists and caller is strictly tokenOwner (no operator burns).
     *      2. Validates btcTaprootAddress on-chain (length 62, "bc1p" prefix, O(1) BIP-173/350
     *         charset, canonical padding, and BIP-350 Bech32m checksum 0x2bc830a3).
     *      3. Rejects self-claims back to custodyVaultBtcAddress.
     *      4. Permanently burns tokenId FIRST so transferring or re-claiming is impossible.
     *      5. Stores the immutable ClaimRecord and emits ClaimRequested.
     * @param tokenId The ERC-721 token ID to burn
     * @param btcTaprootAddress Mainnet Bitcoin Taproot address (bc1p..., 62 lowercase chars)
     */
    function burnAndClaim(uint256 tokenId, string calldata btcTaprootAddress) external {
        address tokenOwner = ownerOf(tokenId);
        if (msg.sender != tokenOwner) {
            revert NotTokenOwner(msg.sender, tokenId);
        }
        if (!_isValidTaprootAddress(btcTaprootAddress)) {
            revert InvalidTaprootAddress();
        }
        if (keccak256(bytes(btcTaprootAddress)) == _custodyVaultBtcAddressHash) {
            revert CannotClaimToCustodyVault();
        }

        string memory inscriptionId = pairedOrdinals[tokenId].inscriptionId;

        // Burn FIRST (CEI pattern): after this line, ownerOf(tokenId) reverts forever.
        _burn(tokenId);

        unchecked {
            totalBurned += 1;
        }

        claims[tokenId] = ClaimRecord({
            claimant: msg.sender,
            btcTaprootAddress: btcTaprootAddress,
            inscriptionId: inscriptionId,
            timestamp: block.timestamp
        });

        emit ClaimRequested(tokenId, msg.sender, inscriptionId, btcTaprootAddress, block.timestamp);
    }

    /**
     * @notice Returns 100% on-chain OpenSea-compatible JSON metadata with zero IPFS.
     * @dev Image resolves directly from Bitcoin via https://ordinals.com/content/<inscriptionId>.
     */
    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        _requireOwned(tokenId);

        PairedOrdinal storage paired = pairedOrdinals[tokenId];

        bytes memory metaHeader = abi.encodePacked(
            '{"name":"',
            paired.displayName,
            '","description":"VibeVault 1:1 Bitcoin Ordinal pass. Burn via burnAndClaim() to receive the underlying Bitcoin L1 inscription directly from the auditable Taproot custody vault with zero middleman fees.","image":"https://ordinals.com/content/',
            paired.inscriptionId,
            '","external_url":"https://ordvibehq.com",'
        );

        bytes memory metaAttrs = abi.encodePacked(
            '"attributes":[{"trait_type":"Bitcoin Inscription ID","value":"',
            paired.inscriptionId,
            '"},{"trait_type":"Parent Inscription","value":"',
            parentInscriptionId,
            '"},{"trait_type":"Custody Vault","value":"',
            custodyVaultBtcAddress,
            '"},{"trait_type":"Tier","value":"',
            paired.tier,
            '"},{"trait_type":"Redeemable","value":"Yes"}]}'
        );

        return string.concat("data:application/json;base64,", Base64.encode(abi.encodePacked(metaHeader, metaAttrs)));
    }

    /**
     * @notice OpenSea collection-level metadata URI (100% on-chain, 0% protocol fee).
     */
    function contractURI() external view returns (string memory) {
        bytes memory json = abi.encodePacked(
            '{"name":"',
            name(),
            '","description":"Open-source 1:1 burnAndClaim ERC-721 protocol bridging EVM liquidity directly to Bitcoin L1 Ordinals with zero IPFS and zero middleman fees. Custody Vault: ',
            custodyVaultBtcAddress,
            '","external_link":"https://ordvibehq.com","seller_fee_basis_points":0}'
        );
        return string.concat("data:application/json;base64,", Base64.encode(json));
    }

    /**
     * @notice Number of unburned EVM passes currently circulating (must match vault balance).
     */
    function circulatingSupply() external view returns (uint256) {
        return totalMinted - totalBurned;
    }

    /**
     * @notice Returns true if tokenId has been burned and claimed via burnAndClaim().
     */
    function isClaimed(uint256 tokenId) external view returns (bool) {
        return claims[tokenId].timestamp != 0;
    }

    /**
     * @notice Public view validator for mainnet Bitcoin Taproot addresses (bc1p..., BIP-350 + BIP-341 lift_x).
     */
    function isValidTaprootAddress(string calldata btcTaprootAddress) external view returns (bool) {
        return _isValidTaprootAddress(btcTaprootAddress);
    }

    /**
     * @notice Public pure validator for canonical Bitcoin Ordinal inscription IDs (<64-hex>i<u32>).
     */
    function isValidInscriptionId(string calldata inscriptionId) external pure returns (bool) {
        return _isValidInscriptionId(inscriptionId);
    }

    /**
     * @dev Strictly validates a canonical Bitcoin Ordinal inscription ID per ord 0.29.1:
     *      - First 64 bytes: lowercase hex [0-9a-f] (canonical uniqueness for inscriptionBound)
     *      - Byte 64: exact ASCII 'i' (0x69)
     *      - Remaining 1..10 bytes: canonical decimal u32 (0..4294967295), no leading zeros
     */
    function _isValidInscriptionId(string memory id) internal pure returns (bool) {
        bytes memory b = bytes(id);
        uint256 len = b.length;
        if (len < 66 || len > 75) {
            return false;
        }

        for (uint256 i = 0; i < 64; ) {
            uint8 ch = uint8(b[i]);
            bool isDigit = ch >= 0x30 && ch <= 0x39;
            bool isLowerHex = ch >= 0x61 && ch <= 0x66;
            if (!isDigit && !isLowerHex) {
                return false;
            }
            unchecked {
                i += 1;
            }
        }

        if (b[64] != 0x69) {
            return false;
        }

        // Forbid leading zeros on multi-digit indices (e.g., "i00" or "i01")
        if (len > 66 && b[65] == 0x30) {
            return false;
        }

        uint64 indexVal = 0;
        for (uint256 i = 65; i < len; ) {
            uint8 ch = uint8(b[i]);
            if (ch < 0x30 || ch > 0x39) {
                return false;
            }
            indexVal = indexVal * 10 + uint64(ch - 0x30);
            if (indexVal > type(uint32).max) {
                return false;
            }
            unchecked {
                i += 1;
            }
        }

        return true;
    }

    /**
     * @dev Strictly validates a Bitcoin mainnet Taproot (P2TR, SegWit v1) address:
     *      - Exact length of 62 ASCII characters
     *      - Exact lowercase prefix "bc1p"
     *      - All remaining 58 characters strictly inside BIP-173/350 charset (O(1) lookup)
     *      - Canonical 4-bit zero padding on the 52nd payload character (index 55)
     *      - Exact BIP-350 Bech32m polymod checksum == 0x2bc830a3
     *      - Decoded 32-byte witness program x satisfies BIP-341 secp256k1 lift_x(x)
     *        (prevents burning an ERC-721 to a provably unspendable off-curve output)
     */
    function _isValidTaprootAddress(string memory addr) internal view returns (bool) {
        bytes memory b = bytes(addr);
        if (b.length != 62) {
            return false;
        }
        // Prefix must be exact lowercase "bc1p"
        if (b[0] != 0x62 || b[1] != 0x63 || b[2] != 0x31 || b[3] != 0x70) {
            return false;
        }

        // Expand HRP "bc" => [3, 3, 0, 2, 3], then witness version 1 ('p' => 1)
        uint32 chk = 1;
        chk = _polymodStep(chk, 3);
        chk = _polymodStep(chk, 3);
        chk = _polymodStep(chk, 0);
        chk = _polymodStep(chk, 2);
        chk = _polymodStep(chk, 3);
        chk = _polymodStep(chk, 1);

        uint256 xOnly = 0;

        for (uint256 i = 4; i < 62; ) {
            uint8 val = _bech32Index(b[i]);
            if (val == 255) {
                return false;
            }
            if (i < 55) {
                // First 51 payload words = 255 MSBs of the 256-bit Taproot output key
                xOnly = (xOnly << 5) | uint256(val);
            } else if (i == 55) {
                // Index 55 is the 52nd 5-bit payload word (1 LSB of pubkey + 4 zero padding bits)
                if ((val & 0x0f) != 0) {
                    return false;
                }
                xOnly = (xOnly << 1) | uint256(val >> 4);
            }
            chk = _polymodStep(chk, val);
            unchecked {
                i += 1;
            }
        }

        if (chk != BECH32M_CONST) {
            return false;
        }

        return _isOnSecp256k1X(xOnly);
    }

    /**
     * @dev Verifies BIP-340/341 lift_x(x): x < P and (x^3 + 7) is a quadratic residue mod P
     *      via EIP-198 modexp precompile (0x05): y = (x^3 + 7)^((P + 1) / 4) mod P, y^2 == rhs.
     */
    function _isOnSecp256k1X(uint256 x) internal view returns (bool) {
        if (x >= SECP256K1_P) {
            return false;
        }
        uint256 rhs = addmod(mulmod(mulmod(x, x, SECP256K1_P), x, SECP256K1_P), 7, SECP256K1_P);
        uint256 y;
        bool ok;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 32) // base length
            mstore(add(ptr, 0x20), 32) // exponent length
            mstore(add(ptr, 0x40), 32) // modulus length
            mstore(add(ptr, 0x60), rhs)
            mstore(add(ptr, 0x80), SECP256K1_SQRT_EXP)
            mstore(add(ptr, 0xa0), SECP256K1_P)
            ok := staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)
            y := mload(ptr)
        }
        if (!ok) {
            return false;
        }
        return mulmod(y, y, SECP256K1_P) == rhs;
    }

    function _bech32Index(bytes1 c) internal pure returns (uint8) {
        uint8 ch = uint8(c);
        if (ch >= 0x61 && ch <= 0x7a) {
            return uint8(BECH32_ALPHA_REV[ch - 0x61]);
        }
        if (ch >= 0x30 && ch <= 0x39) {
            return uint8(BECH32_DIGIT_REV[ch - 0x30]);
        }
        return 255;
    }

    function _polymodStep(uint32 chk, uint8 value) internal pure returns (uint32) {
        uint32 top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ uint32(value);
        if ((top & 1) != 0) chk ^= 0x3b6a57b2;
        if ((top & 2) != 0) chk ^= 0x26508e6d;
        if ((top & 4) != 0) chk ^= 0x1ea119fa;
        if ((top & 8) != 0) chk ^= 0x3d4233dd;
        if ((top & 16) != 0) chk ^= 0x2a1462b3;
        return chk;
    }

    /**
     * @dev Prevents JSON injection and invalid UTF-8 inside on-chain base64 tokenURI/contractURI
     *      metadata by restricting bytes strictly to printable ASCII (0x20..0x7e) excluding
     *      double quotes (0x22) and backslashes (0x5c).
     */
    function _assertSafeJsonString(string memory s) internal pure {
        bytes memory b = bytes(s);
        for (uint256 i = 0; i < b.length; ) {
            uint8 ch = uint8(b[i]);
            if (ch < 0x20 || ch > 0x7e || ch == 0x22 || ch == 0x5c) {
                revert UnsafeMetadataCharacters();
            }
            unchecked {
                i += 1;
            }
        }
    }
}
