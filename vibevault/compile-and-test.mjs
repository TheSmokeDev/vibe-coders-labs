import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as btc from '@scure/btc-signer';
import { compileVibeVault, ARTIFACT_PATH, ROOT_DIR } from './lib/compiler.mjs';
import { VibeVaultEvmSandbox, EvmRevertError } from './lib/evm-sandbox.mjs';
import {
  PARENT_INSCRIPTION_ID,
  CUSTODY_VAULT_BTC_ADDRESS,
  SAMPLE_CLAIMANT_BTC_ADDRESS,
  DEFAULT_MAX_SUPPLY,
  MIN_TAPROOT_POSTAGE_SATS,
  SUPPORTED_CHAINS,
  SAMPLE_GENESIS_ITEMS,
} from './lib/sample-genesis.mjs';
import {
  verifyMainnetTaprootAddress,
  normalizeMainnetTaprootAddress,
  encodeTaprootAddress,
  BECH32M_CONST,
} from './relayer/bech32m.mjs';
import {
  ClaimProcessor,
  PSBT_MAGIC_HEX,
  LEDGER_SCHEMA_VERSION,
  parseOrdUtxoResponse,
  fetchLiveOrdVaultItem,
} from './relayer/claim-processor.mjs';

let passed = 0;
let failed = 0;

async function test(label, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${label}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${label}`);
    console.error(`         ${err instanceof Error ? err.stack || err.message : String(err)}`);
  }
}

async function expectRevert(fn, expectedErrorName) {
  let reverted = false;
  try {
    await fn();
  } catch (err) {
    reverted = true;
    assert.ok(err instanceof EvmRevertError, `Expected EvmRevertError, got: ${err}`);
    if (expectedErrorName) {
      assert.equal(
        err.errorName,
        expectedErrorName,
        `Expected revert "${expectedErrorName}", got "${err.errorName}" (${err.reason})`
      );
    }
  }
  assert.ok(reverted, `Expected transaction/call to revert (${expectedErrorName || 'any'})`);
}

async function main() {
  console.log('\n=======================================================================');
  console.log(' VibeVault v2 Protocol: Solc 0.8.39 + Cancun EVM + BIP-174 PSBT Suite');
  console.log('=======================================================================\n');

  let artifact;
  let sandbox;
  let claimEventFromEvm;

  // Stage 1: Exact pinned solc 0.8.39 compilation
  console.log('Stage 1: Solidity Compilation (solc 0.8.39 exact pin)');
  await test('Compiles VibeVaultERC721.sol v2 with exact solc 0.8.39, 0 warnings, under EIP-170', async () => {
    const res = compileVibeVault({ writeArtifact: true });
    artifact = res.artifact;
    assert.ok(
      artifact.compilerVersion.startsWith('0.8.39+'),
      `Expected exact solc 0.8.39, got ${artifact.compilerVersion}`
    );
    assert.equal(res.warnings.length, 0, `Expected 0 compiler warnings, got ${res.warnings.length}`);
    assert.ok(fs.existsSync(ARTIFACT_PATH), 'Artifact file must exist on disk');
    assert.ok(artifact.bytecode.startsWith('0x') && artifact.bytecode.length > 200);
    assert.ok(
      artifact.deployedBytecodeSizeBytes < artifact.eip170LimitBytes,
      `Bytecode size ${artifact.deployedBytecodeSizeBytes} exceeds EIP-170 limit`
    );
    console.log(
      `         solc ${artifact.compilerVersion} | bytecode ${artifact.deployedBytecodeSizeBytes} / ${artifact.eip170LimitBytes} bytes`
    );
  });

  // Stage 2: Live in-process EVM Cancun execution & contract hardening
  console.log('\nStage 2: Live In-Process EVM Execution (@ethereumjs/vm Cancun)');
  await test('Constructor rejects contractURI JSON injection, 0x7f DEL, bad inscriptionId, bad Taproot, and zero maxSupply', async () => {
    const tmpSandbox = await new VibeVaultEvmSandbox({ artifact, chainId: 8453 }).init();

    // JSON injection / DEL in name_ and symbol_
    const badNames = [
      'Evil","seller_fee_basis_points":9999,"x":"',
      'Bad\\Escape',
      'Line\nBreak',
      `DelChar${String.fromCharCode(0x7f)}`,
    ];
    for (const badName of badNames) {
      await expectRevert(
        () =>
          tmpSandbox.deployVibeVault({
            name: badName,
            symbol: 'VVG',
            custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
            parentInscriptionId: PARENT_INSCRIPTION_ID,
            maxSupply: DEFAULT_MAX_SUPPLY,
          }),
        'UnsafeMetadataCharacters'
      );
    }

    await expectRevert(
      () =>
        tmpSandbox.deployVibeVault({
          name: '',
          symbol: 'VVG',
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          maxSupply: DEFAULT_MAX_SUPPLY,
        }),
      'EmptyMetadataField'
    );

    await expectRevert(
      () =>
        tmpSandbox.deployVibeVault({
          name: 'Valid Name',
          symbol: 'VV"G',
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          maxSupply: DEFAULT_MAX_SUPPLY,
        }),
      'UnsafeMetadataCharacters'
    );

    // URL traversal / malformed parentInscriptionId_
    for (const badParent of [
      '../../evil#frag',
      `${PARENT_INSCRIPTION_ID.toUpperCase()}`,
      `${'a'.repeat(64)}i00`,
      `${'a'.repeat(64)}i01`,
      `${'a'.repeat(64)}i4294967296`,
    ]) {
      await expectRevert(
        () =>
          tmpSandbox.deployVibeVault({
            name: 'VibeVault',
            symbol: 'VVG',
            custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
            parentInscriptionId: badParent,
            maxSupply: DEFAULT_MAX_SUPPLY,
          }),
        'InvalidInscriptionId'
      );
    }

    // Zero maxSupply
    await expectRevert(
      () =>
        tmpSandbox.deployVibeVault({
          name: 'VibeVault',
          symbol: 'VVG',
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          maxSupply: 0,
        }),
      'InvalidMaxSupply'
    );
  });

  await test('Deploys VibeVaultERC721 v2 with immutable maxSupply=3000, custodyVault, parentId, and valid contractURI JSON', async () => {
    sandbox = await new VibeVaultEvmSandbox({ artifact, chainId: 8453 }).init();
    const deployReceipt = await sandbox.deployVibeVault({
      name: 'VibeVault: Vibe Coders Genesis',
      symbol: 'VVG',
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      maxSupply: DEFAULT_MAX_SUPPLY,
    });
    assert.ok(deployReceipt.contractAddress.startsWith('0x'));

    const onChainVault = await sandbox.callView({ functionName: 'custodyVaultBtcAddress' });
    const onChainParent = await sandbox.callView({ functionName: 'parentInscriptionId' });
    const onChainMaxSupply = await sandbox.callView({ functionName: 'maxSupply' });
    assert.equal(onChainVault, CUSTODY_VAULT_BTC_ADDRESS);
    assert.equal(onChainParent, PARENT_INSCRIPTION_ID);
    assert.equal(onChainMaxSupply, BigInt(DEFAULT_MAX_SUPPLY));

    const contractUri = await sandbox.callView({ functionName: 'contractURI' });
    assert.ok(contractUri.startsWith('data:application/json;base64,'));
    const contractMeta = JSON.parse(
      Buffer.from(contractUri.slice('data:application/json;base64,'.length), 'base64').toString('utf8')
    );
    assert.equal(contractMeta.name, 'VibeVault: Vibe Coders Genesis');
    assert.equal(contractMeta.seller_fee_basis_points, 0);
    assert.ok(contractMeta.description.includes(CUSTODY_VAULT_BTC_ADDRESS));
    console.log(
      `         deployed at ${deployReceipt.contractAddress} (gas: ${deployReceipt.gasUsed}, maxSupply: ${onChainMaxSupply})`
    );
  });

  await test('Ownable2Step enforces two-step transferOwnership + acceptOwnership and blocks unauthorized acceptance', async () => {
    // Initiate transfer deployer -> bob
    await sandbox.sendTx({
      from: 'deployer',
      functionName: 'transferOwnership',
      args: [sandbox.accounts.bob.address],
    });
    assert.equal(
      await sandbox.callView({ functionName: 'owner' }),
      sandbox.accounts.deployer.address,
      'owner() must not change until acceptOwnership()'
    );
    assert.equal(
      await sandbox.callView({ functionName: 'pendingOwner' }),
      sandbox.accounts.bob.address
    );

    // Charlie cannot steal pending ownership
    await expectRevert(
      () => sandbox.sendTx({ from: 'charlie', functionName: 'acceptOwnership' }),
      'OwnableUnauthorizedAccount'
    );

    // Bob accepts ownership
    await sandbox.sendTx({ from: 'bob', functionName: 'acceptOwnership' });
    assert.equal(await sandbox.callView({ functionName: 'owner' }), sandbox.accounts.bob.address);
    assert.equal(
      await sandbox.callView({ functionName: 'pendingOwner' }),
      '0x0000000000000000000000000000000000000000'
    );

    // Transfer back bob -> deployer cleanly
    await sandbox.sendTx({
      from: 'bob',
      functionName: 'transferOwnership',
      args: [sandbox.accounts.deployer.address],
    });
    await sandbox.sendTx({ from: 'deployer', functionName: 'acceptOwnership' });
    assert.equal(
      await sandbox.callView({ functionName: 'owner' }),
      sandbox.accounts.deployer.address
    );
  });

  const genesisItem = SAMPLE_GENESIS_ITEMS[0];
  await test('mintPaired emits PairedMinted BEFORE Transfer (_safeMint), blocks malformed inscriptionId, 0x7f DEL, and duplicates', async () => {
    const mintReceipt = await sandbox.sendTx({
      from: 'deployer',
      functionName: 'mintPaired',
      args: [
        sandbox.accounts.alice.address,
        genesisItem.tokenId,
        genesisItem.inscriptionId,
        genesisItem.name,
        genesisItem.tier,
      ],
    });

    const pairedIdx = mintReceipt.events.findIndex((e) => e.name === 'PairedMinted');
    const transferIdx = mintReceipt.events.findIndex((e) => e.name === 'Transfer');
    assert.ok(pairedIdx >= 0 && transferIdx >= 0, 'Expected PairedMinted and Transfer events');
    assert.ok(
      pairedIdx < transferIdx,
      `PairedMinted (idx ${pairedIdx}) must be emitted BEFORE _safeMint Transfer (idx ${transferIdx})`
    );
    assert.equal(mintReceipt.events[pairedIdx].args.inscriptionId, genesisItem.inscriptionId);

    // Duplicate inscriptionId reverts
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            999,
            genesisItem.inscriptionId,
            'Duplicate Attempt',
            'Genesis Wave 01',
          ],
        }),
      'InscriptionAlreadyBound'
    );

    // Malformed inscriptionIds (URL traversal, query string, uppercase hex, leading zero, u32 overflow)
    const badInsIds = [
      '../../etc/passwd',
      `${'a'.repeat(64)}i0?foo=bar`,
      `${'A'.repeat(64)}i0`,
      `${'a'.repeat(64)}i00`,
      `${'a'.repeat(64)}i01`,
      `${'a'.repeat(64)}i4294967296`,
      `${'a'.repeat(63)}i0`,
      `${'g'.repeat(64)}i0`,
    ];
    for (const badId of badInsIds) {
      assert.equal(
        await sandbox.callView({ functionName: 'isValidInscriptionId', args: [badId] }),
        false,
        `isValidInscriptionId should reject ${badId}`
      );
      await expectRevert(
        () =>
          sandbox.sendTx({
            from: 'deployer',
            functionName: 'mintPaired',
            args: [sandbox.accounts.alice.address, 997, badId, 'Bad Inscription', 'Wave 01'],
          }),
        'InvalidInscriptionId'
      );
    }

    // 0x7f DEL in displayName and tier
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            996,
            SAMPLE_GENESIS_ITEMS[1].inscriptionId,
            `Bad${String.fromCharCode(0x7f)}Name`,
            'Wave 01',
          ],
        }),
      'UnsafeMetadataCharacters'
    );
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            995,
            SAMPLE_GENESIS_ITEMS[1].inscriptionId,
            'Valid Name',
            `Bad${String.fromCharCode(0x7f)}Tier`,
          ],
        }),
      'UnsafeMetadataCharacters'
    );

    // Non-ASCII / invalid UTF-8 bytes (>= 0x80) in displayName/tier must revert UnsafeMetadataCharacters
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            993,
            SAMPLE_GENESIS_ITEMS[1].inscriptionId,
            'NonAscii\u00e9Name',
            'Wave 01',
          ],
        }),
      'UnsafeMetadataCharacters'
    );

    // Parent provenance inscription is reserved in constructor and cannot be minted as a child pass
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            992,
            PARENT_INSCRIPTION_ID,
            'Parent Hijack Attempt',
            'Wave 01',
          ],
        }),
      'InscriptionAlreadyBound'
    );

    // Non-owner mint reverts
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'alice',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            994,
            SAMPLE_GENESIS_ITEMS[1].inscriptionId,
            'Unauthorized Mint',
            'Wave 01',
          ],
        }),
      'OwnableUnauthorizedAccount'
    );
  });

  await test('Immutable maxSupply strictly blocks minting beyond cap (MaxSupplyExceeded)', async () => {
    const cappedSandbox = await new VibeVaultEvmSandbox({ artifact, chainId: 8453 }).init();
    await cappedSandbox.deployVibeVault({
      name: 'VibeVault Capped Test',
      symbol: 'VVC',
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      maxSupply: 2,
    });

    for (let i = 0; i < 2; i += 1) {
      const it = SAMPLE_GENESIS_ITEMS[i];
      await cappedSandbox.sendTx({
        from: 'deployer',
        functionName: 'mintPaired',
        args: [cappedSandbox.accounts.alice.address, it.tokenId, it.inscriptionId, it.name, it.tier],
      });
    }

    await expectRevert(
      () =>
        cappedSandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            cappedSandbox.accounts.alice.address,
            SAMPLE_GENESIS_ITEMS[2].tokenId,
            SAMPLE_GENESIS_ITEMS[2].inscriptionId,
            SAMPLE_GENESIS_ITEMS[2].name,
            SAMPLE_GENESIS_ITEMS[2].tier,
          ],
        }),
      'MaxSupplyExceeded'
    );
  });

  await test('tokenURI returns valid 100% on-chain base64 JSON with direct ordinals.com image and zero IPFS', async () => {
    const uri = await sandbox.callView({
      functionName: 'tokenURI',
      args: [genesisItem.tokenId],
    });
    assert.ok(uri.startsWith('data:application/json;base64,'));
    assert.ok(!uri.toLowerCase().includes('ipfs'));

    const meta = JSON.parse(
      Buffer.from(uri.slice('data:application/json;base64,'.length), 'base64').toString('utf8')
    );
    assert.equal(meta.name, genesisItem.name);
    assert.equal(meta.image, `https://ordinals.com/content/${genesisItem.inscriptionId}`);
    const attrMap = new Map(meta.attributes.map((a) => [a.trait_type, a.value]));
    assert.equal(attrMap.get('Bitcoin Inscription ID'), genesisItem.inscriptionId);
    assert.equal(attrMap.get('Parent Inscription'), PARENT_INSCRIPTION_ID);
    assert.equal(attrMap.get('Custody Vault'), CUSTODY_VAULT_BTC_ADDRESS);
  });

  await test('Transfer Alice -> Bob revokes Alice; strict owner-only burnAndClaim rejects BOTH approve() and setApprovalForAll() operators', async () => {
    await sandbox.sendTx({
      from: 'alice',
      functionName: 'transferFrom',
      args: [sandbox.accounts.alice.address, sandbox.accounts.bob.address, genesisItem.tokenId],
    });
    assert.equal(
      await sandbox.callView({ functionName: 'ownerOf', args: [genesisItem.tokenId] }),
      sandbox.accounts.bob.address
    );

    // Seller Alice cannot burn
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'alice',
          functionName: 'burnAndClaim',
          args: [genesisItem.tokenId, SAMPLE_CLAIMANT_BTC_ADDRESS],
        }),
      'NotTokenOwner'
    );

    // Bob grants single-token approve AND collection-wide setApprovalForAll (like OpenSea Seaport) to Charlie
    await sandbox.sendTx({
      from: 'bob',
      functionName: 'approve',
      args: [sandbox.accounts.charlie.address, genesisItem.tokenId],
    });
    await sandbox.sendTx({
      from: 'bob',
      functionName: 'setApprovalForAll',
      args: [sandbox.accounts.charlie.address, true],
    });

    // Charlie STILL CANNOT burnAndClaim Bob's token!
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'charlie',
          functionName: 'burnAndClaim',
          args: [genesisItem.tokenId, SAMPLE_CLAIMANT_BTC_ADDRESS],
        }),
      'NotTokenOwner'
    );

    // Token remains untouched and owned by Bob
    assert.equal(
      await sandbox.callView({ functionName: 'ownerOf', args: [genesisItem.tokenId] }),
      sandbox.accounts.bob.address
    );
  });

  await test('burnAndClaim blocks self-claim to custodyVaultBtcAddress (CannotClaimToCustodyVault) and invalid BTC addresses via O(1) Bech32m', async () => {
    // Self-claim back to custody vault MUST revert CannotClaimToCustodyVault
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'bob',
          functionName: 'burnAndClaim',
          args: [genesisItem.tokenId, CUSTODY_VAULT_BTC_ADDRESS],
        }),
      'CannotClaimToCustodyVault'
    );

    const badAddresses = [
      '0x1234567890abcdef1234567890abcdef12345678',
      'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', // SegWit v0
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl', // 61 chars
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl66', // 63 chars
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dlb', // invalid char 'b'
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl7', // bad checksum
      'bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzs2jkusy', // off-curve x=5 (fails BIP-341 lift_x)
      'bc1plllllllllllllllllllllllllllllllllllllllllllllllllllsr7rg6v', // off-curve x=2^256-1 >= P
      encodeTaprootAddress('0'.repeat(64), 'bc'), // off-curve x=0 (rhs=7 non-residue mod P)
      SAMPLE_CLAIMANT_BTC_ADDRESS.toUpperCase(), // Solidity requires canonical lowercase
      'Bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', // mixed case
      '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', // legacy P2PKH
    ];

    for (const badAddr of badAddresses) {
      assert.equal(
        await sandbox.callView({ functionName: 'isValidTaprootAddress', args: [badAddr] }),
        false,
        `O(1) + lift_x isValidTaprootAddress must reject ${badAddr}`
      );
      assert.equal(
        verifyMainnetTaprootAddress(badAddr).valid,
        false,
        `bech32m.mjs must also reject ${badAddr}`
      );
      await expectRevert(
        () =>
          sandbox.sendTx({
            from: 'bob',
            functionName: 'burnAndClaim',
            args: [genesisItem.tokenId, badAddr],
          }),
        'InvalidTaprootAddress'
      );
    }

    // Fuzz real on-curve secp256k1 Taproot addresses & off-curve witness programs across Solidity, bech32m, and @scure/btc-signer
    for (let i = 1; i <= 10; i += 1) {
      const priv = Uint8Array.from(Buffer.from(i.toString(16).padStart(64, '1'), 'hex'));
      const addr = btc.p2tr(btc.utils.pubSchnorr(priv), undefined, btc.NETWORK).address;
      const jsOk = verifyMainnetTaprootAddress(addr).valid;
      const solOk = await sandbox.callView({ functionName: 'isValidTaprootAddress', args: [addr] });
      assert.equal(jsOk, true);
      assert.equal(solOk, true, `Solidity lift_x validator rejected valid Taproot ${addr}`);
    }
    for (const xHex of [
      '0'.repeat(63) + '1', // on-curve x=1
      '0'.repeat(63) + '5', // off-curve x=5
      '0'.repeat(63) + '6', // on-curve x=6
      '0'.repeat(63) + '7', // off-curve x=7
      'f'.repeat(64), // off-curve >= P
    ]) {
      const addr = encodeTaprootAddress(xHex, 'bc');
      const jsOk = verifyMainnetTaprootAddress(addr).valid;
      const solOk = await sandbox.callView({ functionName: 'isValidTaprootAddress', args: [addr] });
      let scureOk = false;
      try {
        btc.OutScript.encode({ type: 'tr', pubkey: Uint8Array.from(Buffer.from(xHex, 'hex')) });
        scureOk = true;
      } catch {}
      assert.equal(solOk, scureOk, `Solidity vs @scure mismatch for x=${xHex}`);
      assert.equal(jsOk, scureOk, `bech32m vs @scure mismatch for x=${xHex}`);
    }
  });

  await test('Bob burnAndClaim to valid non-vault Taproot burns permanently, emits ClaimRequested, and locks out post-burn ops', async () => {
    const burnReceipt = await sandbox.sendTx({
      from: 'bob',
      functionName: 'burnAndClaim',
      args: [genesisItem.tokenId, SAMPLE_CLAIMANT_BTC_ADDRESS],
    });

    const claimEvt = burnReceipt.events.find((e) => e.name === 'ClaimRequested');
    assert.ok(claimEvt, 'Expected ClaimRequested event');
    assert.equal(claimEvt.args.tokenId, String(genesisItem.tokenId));
    assert.equal(claimEvt.args.claimant, sandbox.accounts.bob.address);
    assert.equal(claimEvt.args.inscriptionId, genesisItem.inscriptionId);
    assert.equal(claimEvt.args.btcTaprootAddress, SAMPLE_CLAIMANT_BTC_ADDRESS);

    claimEventFromEvm = {
      ...claimEvt.args,
      txHash: burnReceipt.txHash,
      blockNumber: burnReceipt.blockNumber,
      currentBlockNumber: burnReceipt.blockNumber + 15,
      finalizedBlockNumber: burnReceipt.blockNumber + 5,
      chainId: burnReceipt.chainId,
      contractAddress: sandbox.contractAddress,
    };

    const record = await sandbox.callView({
      functionName: 'claims',
      args: [genesisItem.tokenId],
    });
    assert.equal(record.claimant, sandbox.accounts.bob.address);
    assert.equal(record.btcTaprootAddress, SAMPLE_CLAIMANT_BTC_ADDRESS);
    assert.equal(record.inscriptionId, genesisItem.inscriptionId);
    assert.ok(record.timestamp > 0n);

    await expectRevert(
      () => sandbox.callView({ functionName: 'ownerOf', args: [genesisItem.tokenId] }),
      'ERC721NonexistentToken'
    );
    await expectRevert(
      () => sandbox.callView({ functionName: 'tokenURI', args: [genesisItem.tokenId] }),
      'ERC721NonexistentToken'
    );
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'bob',
          functionName: 'burnAndClaim',
          args: [genesisItem.tokenId, SAMPLE_CLAIMANT_BTC_ADDRESS],
        }),
      'ERC721NonexistentToken'
    );
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'deployer',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            genesisItem.tokenId,
            SAMPLE_GENESIS_ITEMS[1].inscriptionId,
            'Re-mint Burned Attempt',
            'Wave 01',
          ],
        }),
      'TokenAlreadyBound'
    );
    assert.equal(await sandbox.callView({ functionName: 'circulatingSupply' }), 0n);
  });

  await test('Deploys identically on Robinhood Chain (4663) and verifies live Robinhood RPC/Blockscout config', async () => {
    const rhChain = SUPPORTED_CHAINS.find((c) => c.chainId === 4663);
    assert.ok(rhChain, 'Robinhood Chain 4663 must be configured');
    assert.equal(rhChain.rpcExample, 'https://rpc.mainnet.chain.robinhood.com');
    assert.equal(rhChain.explorerUrl, 'https://robinhoodchain.blockscout.com');

    const rhSandbox = await new VibeVaultEvmSandbox({ artifact, chainId: 4663 }).init();
    const deployReceipt = await rhSandbox.deployVibeVault({
      name: 'VibeVault: Vibe Coders Genesis',
      symbol: 'VVG',
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      maxSupply: DEFAULT_MAX_SUPPLY,
    });
    assert.equal(deployReceipt.chainId, 4663);
    assert.equal(await rhSandbox.callView({ functionName: 'maxSupply' }), BigInt(DEFAULT_MAX_SUPPLY));
  });

  // Stage 3: BIP-350 Bech32m, @scure/btc-signer BIP-174 Taproot PSBTs, 330-sat FIFO & Finality
  console.log('\nStage 3: BIP-350 QR Normalization, Real BIP-174 Taproot PSBT & Finality Relayer');

  await test('bech32m.mjs validates Taproot, normalizes uppercase QR BC1P..., and rejects mixed-case & bad checksums', async () => {
    const okVault = verifyMainnetTaprootAddress(CUSTODY_VAULT_BTC_ADDRESS);
    assert.equal(okVault.valid, true);
    assert.equal(okVault.encoding, 'bech32m');
    assert.equal(okVault.polymodHex, `0x${BECH32M_CONST.toString(16)}`);
    assert.equal(okVault.tweakedOutputKeyHex.length, 64);
    assert.ok(okVault.scriptPubKeyHex.startsWith('5120') && okVault.scriptPubKeyHex.length === 68);
    assert.equal(encodeTaprootAddress(okVault.tweakedOutputKeyHex, 'bc'), CUSTODY_VAULT_BTC_ADDRESS);

    // Uppercase QR code normalization
    const qrUpper = SAMPLE_CLAIMANT_BTC_ADDRESS.toUpperCase();
    const normUpper = normalizeMainnetTaprootAddress(`  ${qrUpper}  `);
    assert.equal(normUpper.valid, true);
    assert.equal(normUpper.address, SAMPLE_CLAIMANT_BTC_ADDRESS);
    assert.equal(normUpper.normalizedFromUppercase, true);

    // Mixed case strictly rejected per BIP-173/350
    const mixed = 'Bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0';
    assert.equal(normalizeMainnetTaprootAddress(mixed).valid, false);
    assert.equal(verifyMainnetTaprootAddress(encodeTaprootAddress(okVault.tweakedOutputKeyHex, 'tb')).valid, false);
    assert.equal(verifyMainnetTaprootAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid, false);
  });

  await test('BIP-174 PSBT Mode A: verified untweaked tapInternalKey P round-trips via fromPSBT() and passes real BIP-340 Schnorr sign+finalize', async () => {
    const privKey = Uint8Array.from(
      Buffer.from('a1547d0a01c9acb2b8a4128f97bbcd74d9a5750a9a3d1571ee3d9840b41d1fbb', 'hex')
    );
    const untweakedP = btc.utils.pubSchnorr(privKey);
    const vaultPayment = btc.p2tr(untweakedP, undefined, btc.NETWORK);
    const tweakedQHex = Buffer.from(vaultPayment.tweakedPubkey).toString('hex');
    const untweakedPHex = Buffer.from(untweakedP).toString('hex');
    assert.notEqual(untweakedPHex, tweakedQHex, 'Untweaked P must differ from tweaked Q');

    const processor = new ClaimProcessor({
      custodyVaultBtcAddress: vaultPayment.address,
      custodyVaultTapInternalKey: untweakedPHex,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      custodyInventory: [
        {
          ...SAMPLE_GENESIS_ITEMS[0],
          utxoAddress: vaultPayment.address,
        },
      ],
      minConfirmations: 12,
    });

    const res = processor.processClaimEvent(claimEventFromEvm);
    assert.equal(res.accepted, true, `Expected Mode A claim acceptance: ${res.reason}`);
    assert.equal(res.dispatch.psbt.format, 'BIP-174-PSBTv0');
    assert.equal(res.dispatch.psbt.psbtKeyMode, 'KEY_PATH_WITH_VERIFIED_INTERNAL_KEY');
    assert.equal(res.dispatch.psbt.tapInternalKeyIncluded, true);
    assert.ok(res.dispatch.psbt.hex.startsWith(PSBT_MAGIC_HEX));
    assert.ok(res.dispatch.psbt.base64.startsWith('cHNidP8'));
    assert.equal(res.dispatch.psbt.outputValueSats, MIN_TAPROOT_POSTAGE_SATS);

    // Round-trip decode with @scure/btc-signer and actually sign + finalize with privKey!
    const psbtBytes = Uint8Array.from(Buffer.from(res.dispatch.psbt.base64, 'base64'));
    const decoded = btc.Transaction.fromPSBT(psbtBytes);
    assert.equal(decoded.inputsLength, 1);
    assert.equal(decoded.outputsLength, 1);
    const in0 = decoded.getInput(0);
    assert.equal(Buffer.from(in0.tapInternalKey).toString('hex'), untweakedPHex);
    assert.notEqual(Buffer.from(in0.tapInternalKey).toString('hex'), tweakedQHex);
    assert.equal(in0.witnessUtxo.amount, 330n);

    // Prove real hardware/cold-signer compatibility by signing and finalizing BIP-340 Schnorr witness
    decoded.sign(privKey);
    decoded.finalize();
    const finalIn0 = decoded.getInput(0);
    assert.ok(finalIn0.finalScriptWitness && finalIn0.finalScriptWitness.length === 1);
    assert.equal(
      finalIn0.finalScriptWitness[0].length,
      64,
      'Expected 64-byte BIP-340 Taproot key-path Schnorr signature'
    );
    console.log(
      `         BIP-174 PSBT (${res.dispatch.psbt.byteLength} B) signed & finalized into valid 64B BIP-340 Schnorr witness`
    );

    // Also verify Mode A with tapMerkleRoot (0x18) round-trip + signing
    const merkleRoot = Uint8Array.from(Buffer.from('ab'.repeat(32), 'hex'));
    const [tweakedTreeQ] = btc.utils.taprootTweakPubkey(untweakedP, merkleRoot);
    const treeVaultAddr = encodeTaprootAddress(Buffer.from(tweakedTreeQ).toString('hex'), 'bc');
    const treeProc = new ClaimProcessor({
      custodyVaultBtcAddress: treeVaultAddr,
      custodyVaultTapInternalKey: untweakedPHex,
      custodyVaultTapMerkleRoot: Buffer.from(merkleRoot).toString('hex'),
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      custodyInventory: [{ ...SAMPLE_GENESIS_ITEMS[1], utxoAddress: treeVaultAddr }],
      minConfirmations: 12,
    });
    const treeRes = treeProc.processClaimEvent({
      ...claimEventFromEvm,
      tokenId: '2',
      inscriptionId: SAMPLE_GENESIS_ITEMS[1].inscriptionId,
    });
    assert.equal(treeRes.accepted, true);
    assert.equal(treeRes.dispatch.psbt.tapMerkleRootIncluded, true);
    const decodedTree = btc.Transaction.fromPSBT(
      Uint8Array.from(Buffer.from(treeRes.dispatch.psbt.base64, 'base64'))
    );
    assert.equal(Buffer.from(decodedTree.getInput(0).tapMerkleRoot).toString('hex'), 'ab'.repeat(32));
    decodedTree.sign(privKey);
    decodedTree.finalize();
    assert.equal(decodedTree.getInput(0).finalScriptWitness[0].length, 64);
  });

  await test('BIP-174 PSBT Mode C (Adversarial): tweaked Q as tapInternalKey & off-curve custody vault THROW; off-curve destination rejects non-throwing', async () => {
    const vaultAudit = verifyMainnetTaprootAddress(CUSTODY_VAULT_BTC_ADDRESS);
    assert.throws(
      () =>
        new ClaimProcessor({
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
          custodyVaultTapInternalKey: vaultAudit.tweakedOutputKeyHex,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          custodyInventory: [],
        }),
      /does not tweak to custodyVaultBtcAddress/i
    );

    // Watch-only constructor must reject off-curve custody vault address
    const offCurveAddr = 'bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzs2jkusy';
    assert.throws(
      () =>
        new ClaimProcessor({
          custodyVaultBtcAddress: offCurveAddr,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          custodyInventory: [],
        }),
      /secp256k1/i
    );

    // Off-curve destination in processClaimEvent must reject cleanly without throwing uncaught
    const proc = new ClaimProcessor({
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      custodyInventory: SAMPLE_GENESIS_ITEMS,
      minConfirmations: 0,
    });
    const offCurveRes = proc.processClaimEvent({
      ...claimEventFromEvm,
      btcTaprootAddress: offCurveAddr,
    });
    assert.equal(offCurveRes.accepted, false);
    assert.equal(offCurveRes.code, 'INVALID_TAPROOT_ADDRESS');
  });

  await test('BIP-174 PSBT Mode B (Watch-Only Descriptor Mode): omits tapInternalKey, persists in os.tmpdir(), and blocks replay after reload', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibevault-v2-test-'));
    const tempLedger = path.join(tempDir, 'ledger.json');
    try {
      const processor = new ClaimProcessor({
        custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        parentInscriptionId: PARENT_INSCRIPTION_ID,
        ledgerPath: tempLedger,
        custodyInventory: SAMPLE_GENESIS_ITEMS,
        minConfirmations: 12,
      });

      const result = processor.processClaimEvent(claimEventFromEvm);
      assert.equal(result.accepted, true, `Expected claim to be accepted: ${result.reason}`);
      assert.equal(result.dispatch.signingMode, 'UNSIGNED_BIP174_PSBT_NO_HOT_KEYS');
      assert.equal(result.dispatch.psbt.psbtKeyMode, 'WATCH_ONLY_DESCRIPTOR_MODE');
      assert.equal(result.dispatch.psbt.tapInternalKeyIncluded, false);
      assert.ok(result.dispatch.psbt.base64.startsWith('cHNidP8'));
      assert.equal(result.dispatch.psbt.outputValueSats, 330);

      // Verify watch-only PSBT decodes cleanly and omits tapInternalKey
      const decoded = btc.Transaction.fromPSBT(
        Uint8Array.from(Buffer.from(result.dispatch.psbt.base64, 'base64'))
      );
      assert.equal(decoded.getInput(0).tapInternalKey, undefined);
      assert.equal(decoded.getInput(0).witnessUtxo.amount, 330n);
      assert.equal(decoded.getOutput(0).amount, 330n);
      assert.ok(fs.existsSync(tempLedger));

      // Duplicate replay blocked before & after disk reload
      assert.equal(processor.processClaimEvent(claimEventFromEvm).code, 'DUPLICATE_TOKEN_CLAIM');
      const reloaded = new ClaimProcessor({
        custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        parentInscriptionId: PARENT_INSCRIPTION_ID,
        ledgerPath: tempLedger,
        custodyInventory: SAMPLE_GENESIS_ITEMS,
        minConfirmations: 12,
      });
      assert.equal(reloaded.ledger.schemaVersion, LEDGER_SCHEMA_VERSION);
      assert.equal(reloaded.processClaimEvent(claimEventFromEvm).code, 'DUPLICATE_TOKEN_CLAIM');

      // Off-chain defense-in-depth rejects self-claim to custody vault
      const selfClaim = reloaded.processClaimEvent({
        ...claimEventFromEvm,
        tokenId: '2',
        inscriptionId: SAMPLE_GENESIS_ITEMS[1].inscriptionId,
        btcTaprootAddress: CUSTODY_VAULT_BTC_ADDRESS,
      });
      assert.equal(selfClaim.accepted, false);
      assert.equal(selfClaim.code, 'SELF_CLAIM_TO_CUSTODY_VAULT');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  await test('Strict 330-sat live UTXO, Ordinal FIFO safety, and ord 0.29.1 JSON parser reject stale/dust/multi-inscription UTXOs', async () => {
    const proc = new ClaimProcessor({
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      custodyInventory: [],
      minConfirmations: 0,
    });

    // Missing txid (no genesis inscriptionId fallback!)
    assert.throws(
      () =>
        proc.registerVaultItem({
          inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
          vout: 17,
          satpointOffset: 0,
          valueSats: 330,
        }),
      /explicit live 64-hex txid/i
    );

    // Missing valueSats or dust < 330 (no silent 546 fallback!)
    assert.throws(
      () =>
        proc.registerVaultItem({
          inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
          txid: SAMPLE_GENESIS_ITEMS[0].txid,
          vout: 17,
          satpointOffset: 0,
        }),
      /valueSats >= 330/i
    );
    assert.throws(
      () =>
        proc.registerVaultItem({
          inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
          txid: SAMPLE_GENESIS_ITEMS[0].txid,
          vout: 17,
          satpointOffset: 0,
          valueSats: 329,
        }),
      /valueSats >= 330/i
    );

    // FIFO violation at registration (satpointOffset >= valueSats)
    assert.throws(
      () =>
        proc.registerVaultItem({
          inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
          txid: SAMPLE_GENESIS_ITEMS[0].txid,
          vout: 17,
          satpointOffset: 330,
          valueSats: 330,
        }),
      /Ordinal FIFO violation/i
    );

    // Spent / co-located / wrong-address UTXOs rejected
    assert.throws(
      () => proc.registerVaultItem({ ...SAMPLE_GENESIS_ITEMS[0], spent: true }),
      /already spent/i
    );
    assert.throws(
      () => proc.registerVaultItem({ ...SAMPLE_GENESIS_ITEMS[0], inscriptionsOnUtxo: 2 }),
      /multi-inscription UTXO/i
    );
    assert.throws(
      () => proc.registerVaultItem({ ...SAMPLE_GENESIS_ITEMS[0], utxoAddress: SAMPLE_CLAIMANT_BTC_ADDRESS }),
      /does not match custody vault/i
    );

    // FIFO violation at output construction (satpointOffset=400 inside 600-sat UTXO, outputValueSats=350 -> would lose inscription!)
    proc.registerVaultItem({
      ...SAMPLE_GENESIS_ITEMS[1],
      satpointOffset: 400,
      satpoint: `${SAMPLE_GENESIS_ITEMS[1].txid}:${SAMPLE_GENESIS_ITEMS[1].vout}:400`,
      valueSats: 600,
    });
    const badFifo = proc.processClaimEvent({
      ...claimEventFromEvm,
      tokenId: '2',
      inscriptionId: SAMPLE_GENESIS_ITEMS[1].inscriptionId,
      outputValueSats: 350,
    });
    assert.equal(badFifo.accepted, false);
    assert.equal(badFifo.code, 'ORDINAL_FIFO_UNSAFE');

    // Valid ord 0.29.1 API response parsing + spent/co-located rejections
    const item0 = SAMPLE_GENESIS_ITEMS[0];
    const parsedOrd = parseOrdUtxoResponse({
      inscriptionJson: {
        id: item0.inscriptionId,
        number: item0.inscriptionNumber,
        address: CUSTODY_VAULT_BTC_ADDRESS,
        satpoint: item0.satpoint,
        value: 330,
      },
      outputJson: {
        outpoint: `${item0.txid}:${item0.vout}`,
        address: CUSTODY_VAULT_BTC_ADDRESS,
        value: 330,
        spent: false,
        indexed: true,
        confirmations: 42,
        inscriptions: [item0.inscriptionId],
      },
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
    });
    assert.equal(parsedOrd.valueSats, 330);
    assert.equal(parsedOrd.satpointOffset, 0);

    assert.throws(
      () =>
        parseOrdUtxoResponse({
          inscriptionJson: { id: item0.inscriptionId, satpoint: item0.satpoint },
          outputJson: {
            outpoint: `${item0.txid}:${item0.vout}`,
            address: CUSTODY_VAULT_BTC_ADDRESS,
            value: 330,
            spent: false,
            indexed: true,
            inscriptions: [item0.inscriptionId, SAMPLE_GENESIS_ITEMS[1].inscriptionId],
          },
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        }),
      /must contain solely inscription/i
    );

    // Fail-closed ord checks: omitted spent, omitted indexed, null address, Runes present, and fetchLiveOrdVaultItem ID spoofing
    assert.throws(
      () =>
        parseOrdUtxoResponse({
          inscriptionJson: { id: item0.inscriptionId, satpoint: item0.satpoint },
          outputJson: {
            outpoint: `${item0.txid}:${item0.vout}`,
            address: CUSTODY_VAULT_BTC_ADDRESS,
            value: 330,
            indexed: true,
            inscriptions: [item0.inscriptionId],
          },
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        }),
      /spent === false/i
    );
    assert.throws(
      () =>
        parseOrdUtxoResponse({
          inscriptionJson: { id: item0.inscriptionId, satpoint: item0.satpoint },
          outputJson: {
            outpoint: `${item0.txid}:${item0.vout}`,
            address: CUSTODY_VAULT_BTC_ADDRESS,
            value: 330,
            spent: false,
            inscriptions: [item0.inscriptionId],
          },
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        }),
      /indexed === true/i
    );
    assert.throws(
      () =>
        parseOrdUtxoResponse({
          inscriptionJson: { id: item0.inscriptionId, address: CUSTODY_VAULT_BTC_ADDRESS, satpoint: item0.satpoint },
          outputJson: {
            outpoint: `${item0.txid}:${item0.vout}`,
            address: null,
            value: 330,
            spent: false,
            indexed: true,
            inscriptions: [item0.inscriptionId],
          },
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        }),
      /missing a valid outputJson\.address/i
    );
    assert.throws(
      () =>
        parseOrdUtxoResponse({
          inscriptionJson: { id: item0.inscriptionId, satpoint: item0.satpoint },
          outputJson: {
            outpoint: `${item0.txid}:${item0.vout}`,
            address: CUSTODY_VAULT_BTC_ADDRESS,
            value: 330,
            spent: false,
            indexed: true,
            runes: { 'UNCOMMON•GOODS': { amount: 1 } },
            inscriptions: [item0.inscriptionId],
          },
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        }),
      /Runes/i
    );

    // fetchLiveOrdVaultItem must reject spoofed inscription.id from an upstream ord response
    await assert.rejects(
      () =>
        fetchLiveOrdVaultItem({
          ordBaseUrl: 'http://ord.mock',
          inscriptionId: item0.inscriptionId,
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
          fetchImpl: async (url) => ({
            ok: true,
            json: async () =>
              url.includes('/inscription/')
                ? {
                    id: SAMPLE_GENESIS_ITEMS[1].inscriptionId,
                    satpoint: SAMPLE_GENESIS_ITEMS[1].satpoint,
                    address: CUSTODY_VAULT_BTC_ADDRESS,
                  }
                : {
                    outpoint: `${SAMPLE_GENESIS_ITEMS[1].txid}:${SAMPLE_GENESIS_ITEMS[1].vout}`,
                    address: CUSTODY_VAULT_BTC_ADDRESS,
                    value: 330,
                    spent: false,
                    indexed: true,
                    inscriptions: [SAMPLE_GENESIS_ITEMS[1].inscriptionId],
                  },
          }),
        }),
      /ord inscription ID mismatch/i
    );

    // Duplicate Bitcoin UTXO outpoint (txid:vout) across distinct inscriptions MUST throw
    proc.registerVaultItem(item0);
    assert.throws(
      () =>
        proc.registerVaultItem({
          ...SAMPLE_GENESIS_ITEMS[2],
          txid: item0.txid,
          vout: item0.vout,
          satpointOffset: 0,
          satpoint: `${item0.txid}:${item0.vout}:0`,
          valueSats: 330,
        }),
      /Duplicate Bitcoin UTXO outpoint/i
    );
  });

  await test('Multi-chain composite ledger key allows same tokenId across Base (8453) & Robinhood (4663) while blocking cross-chain inscription replay & enforcing finality', async () => {
    const processor = new ClaimProcessor({
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
      custodyInventory: SAMPLE_GENESIS_ITEMS,
      minConfirmations: 12,
      requireFinalizedBlock: true,
    });

    const baseContract = '0x1111111111111111111111111111111111111111';
    const rhContract = '0x2222222222222222222222222222222222222222';

    // Unfinalized event rejected transiently (blockNumber 500 > finalizedBlockNumber 490)
    const unfinalized = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 8453,
      contractAddress: baseContract,
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 500,
      finalizedBlockNumber: 490,
    });
    assert.equal(unfinalized.accepted, false);
    assert.equal(unfinalized.code, 'INSUFFICIENT_FINALITY');
    assert.equal(unfinalized.transient, true);

    // Same event SUCCEEDS once finalizedBlockNumber >= 500 AND confirmations >= 12
    const baseNotEnoughConf = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 8453,
      contractAddress: baseContract,
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 500,
      currentBlockNumber: 505, // only 6 confirmations (< 12) even though finalized!
      finalizedBlockNumber: 500,
    });
    assert.equal(baseNotEnoughConf.accepted, false);
    assert.equal(baseNotEnoughConf.code, 'INSUFFICIENT_FINALITY');

    // Conflicting confirmations vs currentBlockNumber MUST reject INVALID_EVM_EVENT
    const spoofedConf = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 8453,
      contractAddress: baseContract,
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 500,
      currentBlockNumber: 500,
      confirmations: 99,
      finalizedBlockNumber: 500,
    });
    assert.equal(spoofedConf.accepted, false);
    assert.equal(spoofedConf.code, 'INVALID_EVM_EVENT');

    // Unsafe integer blockNumber and invalid claimant address MUST reject INVALID_EVM_EVENT
    const unsafeInt = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 8453,
      contractAddress: baseContract,
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 1e20,
      finalizedBlockNumber: 1e20,
    });
    assert.equal(unsafeInt.accepted, false);
    assert.equal(unsafeInt.code, 'INVALID_EVM_EVENT');

    const badClaimant = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 8453,
      contractAddress: baseContract,
      claimant: 'not-an-address',
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 500,
      currentBlockNumber: 520,
      finalizedBlockNumber: 505,
    });
    assert.equal(badClaimant.accepted, false);
    assert.equal(badClaimant.code, 'INVALID_EVM_EVENT');

    const baseOk = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 8453,
      contractAddress: baseContract,
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 500,
      currentBlockNumber: 520,
      finalizedBlockNumber: 500,
    });
    assert.equal(baseOk.accepted, true);
    assert.equal(baseOk.dispatch.claimKey, `8453:${baseContract}:1`);

    // Same tokenId=1 on Robinhood Chain (4663) with a DIFFERENT inscription SUCCEEDS
    const rhOk = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 4663,
      contractAddress: rhContract,
      tokenId: '1',
      inscriptionId: SAMPLE_GENESIS_ITEMS[1].inscriptionId,
      blockNumber: 129711900,
      currentBlockNumber: 129712000,
      finalizedBlockNumber: 129711974,
    });
    assert.equal(rhOk.accepted, true);
    assert.equal(rhOk.dispatch.claimKey, `4663:${rhContract}:1`);

    // Cross-chain duplicate inscriptionId STILL BLOCKED globally
    const crossChainDup = processor.processClaimEvent({
      ...claimEventFromEvm,
      chainId: 1,
      contractAddress: '0x3333333333333333333333333333333333333333',
      tokenId: '99',
      inscriptionId: SAMPLE_GENESIS_ITEMS[0].inscriptionId,
      blockNumber: 21000000,
      currentBlockNumber: 21000020,
      finalizedBlockNumber: 21000010,
    });
    assert.equal(crossChainDup.accepted, false);
    assert.equal(crossChainDup.code, 'DUPLICATE_INSCRIPTION_CLAIM');

    // Strict ledger reload rejects vault mismatch and legacy v1 schema
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibevault-ledger-guard-'));
    try {
      const badLedgerPath = path.join(tmpDir, 'legacy.json');
      fs.writeFileSync(
        badLedgerPath,
        JSON.stringify({
          schemaVersion: 'vibevault-dispatch-ledger/v1',
          custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          claimedTokenIds: { '1': 'vv_old' },
          claimedInscriptionIds: {},
        })
      );
      assert.throws(
        () =>
          new ClaimProcessor({
            custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
            parentInscriptionId: PARENT_INSCRIPTION_ID,
            ledgerPath: badLedgerPath,
          }),
        /Unsupported ledger schemaVersion/i
      );

      const mismatchLedgerPath = path.join(tmpDir, 'mismatch.json');
      fs.writeFileSync(
        mismatchLedgerPath,
        JSON.stringify({
          schemaVersion: LEDGER_SCHEMA_VERSION,
          custodyVaultBtcAddress: SAMPLE_CLAIMANT_BTC_ADDRESS,
          parentInscriptionId: PARENT_INSCRIPTION_ID,
          claimedTokenIds: {},
          claimedInscriptionIds: {},
        })
      );
      assert.throws(
        () =>
          new ClaimProcessor({
            custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
            parentInscriptionId: PARENT_INSCRIPTION_ID,
            ledgerPath: mismatchLedgerPath,
          }),
        /custodyVaultBtcAddress mismatch/i
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('Zero test drift: relayer/state/ has no leftover test-ledger-*.json files', async () => {
    const stateDir = path.join(ROOT_DIR, 'relayer', 'state');
    if (fs.existsSync(stateDir)) {
      const leftover = fs.readdirSync(stateDir).filter((f) => f.startsWith('test-ledger-'));
      assert.equal(leftover.length, 0, `Found leftover test ledgers: ${leftover.join(', ')}`);
    }
  });

  console.log('\n=======================================================================');
  console.log(` RESULTS: ${passed} passed, ${failed} failed`);
  console.log('=======================================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
