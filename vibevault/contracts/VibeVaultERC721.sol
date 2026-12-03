// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

/**
 * @title VibeVaultERC721
 * @notice Open-source cross-chain 1:1 burnAndClaim ERC-721 protocol bridging
 *         EVM liquidity (Base 8453, Robinhood Chain 4663, Ethereum Mainnet 1)
 *         directly to Bitcoin L1 Ordinals with zero IPFS and zero middleman fees.
 * @dev Security guarantees:
 *      1. Every tokenId is permanently bound 1:1 to a unique Bitcoin inscriptionId.
 *         Duplicate inscription bindings and re-minting burned tokenIds revert.
 *      2. On-chain metadata (tokenURI) uses zero IPFS and points directly to
 *         https://ordinals.com/content/<inscriptionId>.
 *      3. burnAndClaim() enforces authorization via _isAuthorized, strictly validates
 *         mainnet Bitcoin Taproot addresses (bc1p..., length 62, BIP-173/350 charset,
 *         zero-padding, and full BIP-350 Bech32m checksum 0x2bc830a3), burns the token
 *         FIRST (Checks-Effects-Interactions), records the immutable ClaimRecord, and
 *         emits ClaimRequested for the Bitcoin L1 PSBT relayer.
 *      4. Once burned, ownerOf, transferFrom, and repeat burnAndClaim calls revert.
 */
contract VibeVaultERC721 is ERC721, Ownable {
    using Strings for uint256;

    /// @dev BIP-173 / BIP-350 Bech32 lowercase character set (32 characters).
    bytes32 private constant BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    /// @dev BIP-350 Bech32m final polymod constant for SegWit v1+ (Taproot).
    uint32 private constant BECH32M_CONST = 0x2bc830a3;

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

    /// @notice Parent Bitcoin Ordinal inscription ID anchoring the provenance tree.
    /// @dev Set once in the constructor with no setter (effectively immutable on-chain).
    string public parentInscriptionId;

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
    error InvalidInscriptionId();
    error EmptyMetadataField();
    error UnsafeMetadataCharacters();
    error InscriptionAlreadyBound(bytes32 inscriptionHash);
    error TokenAlreadyBound(uint256 tokenId);
    error NotTokenOwnerOrApproved(address caller, uint256 tokenId);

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
     * @param parentInscriptionId_ Bitcoin parent inscription ID (e.g., c0de...i0)
     * @param initialOwner Admin address authorized to mint paired wave passes
     */
    constructor(
        string memory name_,
        string memory symbol_,
        string memory custodyVaultBtcAddress_,
        string memory parentInscriptionId_,
        address initialOwner
    ) ERC721(name_, symbol_) Ownable(initialOwner) {
        if (!_isValidTaprootAddress(custodyVaultBtcAddress_)) {
            revert InvalidTaprootAddress();
        }
        if (bytes(parentInscriptionId_).length == 0) {
            revert InvalidInscriptionId();
        }
        _assertSafeJsonString(parentInscriptionId_);

        custodyVaultBtcAddress = custodyVaultBtcAddress_;
        parentInscriptionId = parentInscriptionId_;
    }

    /**
     * @notice Mint a new ERC-721 permanently paired 1:1 to a Bitcoin L1 Ordinal inscription.
     * @dev Owner-only. Rejects duplicate inscription IDs and prevents re-using any tokenId
     *      (including previously burned tokenIds).
     * @param to Recipient EVM address
     * @param tokenId Unique EVM token ID
     * @param inscriptionId Bitcoin inscription ID (<txid>i<index>)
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
        if (bytes(inscriptionId).length == 0) {
            revert InvalidInscriptionId();
        }
        if (bytes(displayName).length == 0 || bytes(tier).length == 0) {
            revert EmptyMetadataField();
        }

        _assertSafeJsonString(inscriptionId);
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

        _safeMint(to, tokenId);

        emit PairedMinted(tokenId, to, inscriptionId, displayName, tier);
    }

    /**
     * @notice Permanently burn this ERC-721 to claim its paired 1:1 Bitcoin L1 Ordinal.
     * @dev Enforces Checks-Effects-Interactions:
     *      1. Verifies token exists and caller is owner or approved operator.
     *      2. Validates btcTaprootAddress on-chain (length 62, "bc1p" prefix, BIP-173/350
     *         charset, canonical padding, and BIP-350 Bech32m checksum 0x2bc830a3).
     *      3. Permanently burns tokenId FIRST so transferring or re-claiming is impossible.
     *      4. Stores the immutable ClaimRecord and emits ClaimRequested.
     * @param tokenId The ERC-721 token ID to burn
     * @param btcTaprootAddress Mainnet Bitcoin Taproot address (bc1p..., 62 lowercase chars)
     */
    function burnAndClaim(uint256 tokenId, string calldata btcTaprootAddress) external {
        address tokenOwner = ownerOf(tokenId);
        if (!_isAuthorized(tokenOwner, msg.sender, tokenId)) {
            revert NotTokenOwnerOrApproved(msg.sender, tokenId);
        }
        if (!_isValidTaprootAddress(btcTaprootAddress)) {
            revert InvalidTaprootAddress();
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
     * @notice Public pure validator for mainnet Bitcoin Taproot addresses (bc1p..., BIP-350).
     */
    function isValidTaprootAddress(string calldata btcTaprootAddress) external pure returns (bool) {
        return _isValidTaprootAddress(btcTaprootAddress);
    }

    /**
     * @dev Strictly validates a Bitcoin mainnet Taproot (P2TR, SegWit v1) address:
     *      - Exact length of 62 ASCII characters
     *      - Exact lowercase prefix "bc1p"
     *      - All remaining 58 characters strictly inside BIP-173/350 charset
     *      - Canonical 4-bit zero padding on the 52nd payload character (index 55)
     *      - Exact BIP-350 Bech32m polymod checksum == 0x2bc830a3
     */
    function _isValidTaprootAddress(string memory addr) internal pure returns (bool) {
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

        for (uint256 i = 4; i < 62; ) {
            uint8 val = _bech32Index(b[i]);
            if (val == 255) {
                return false;
            }
            // Index 55 is the 52nd 5-bit payload symbol (260 bits = 256-bit pubkey + 4 zero bits)
            if (i == 55 && (val & 0x0f) != 0) {
                return false;
            }
            chk = _polymodStep(chk, val);
            unchecked {
                i += 1;
            }
        }

        return chk == BECH32M_CONST;
    }

    function _bech32Index(bytes1 c) internal pure returns (uint8) {
        for (uint8 j = 0; j < 32; ) {
            if (BECH32_CHARSET[j] == c) {
                return j;
            }
            unchecked {
                j += 1;
            }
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
     * @dev Prevents JSON injection inside on-chain base64 tokenURI metadata by rejecting
     *      double quotes (0x22), backslashes (0x5c), and ASCII control bytes (< 0x20).
     */
    function _assertSafeJsonString(string memory s) internal pure {
        bytes memory b = bytes(s);
        for (uint256 i = 0; i < b.length; ) {
            uint8 ch = uint8(b[i]);
            if (ch < 0x20 || ch == 0x22 || ch == 0x5c) {
                revert UnsafeMetadataCharacters();
            }
            unchecked {
                i += 1;
            }
        }
    }
}
