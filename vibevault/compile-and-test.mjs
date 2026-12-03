import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { compileVibeVault, ARTIFACT_PATH, ROOT_DIR } from './lib/compiler.mjs';
import { VibeVaultEvmSandbox, EvmRevertError } from './lib/evm-sandbox.mjs';
import {
  PARENT_INSCRIPTION_ID,
  CUSTODY_VAULT_BTC_ADDRESS,
  SAMPLE_GENESIS_ITEMS,
} from './lib/sample-genesis.mjs';
import {
  verifyMainnetTaprootAddress,
  encodeTaprootAddress,
  BECH32M_CONST,
} from './relayer/bech32m.mjs';
import { ClaimProcessor } from './relayer/claim-processor.mjs';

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
  console.log('\n====================================================================');
  console.log(' VibeVault Open-Source Protocol: Compile + Live EVM + Relayer Suite');
  console.log('====================================================================\n');

  let artifact;
  let sandbox;
  let claimEventFromEvm;

  // 1. Compile Solidity contract with solc
  console.log('Stage 1: Solidity Compilation (solc)');
  await test('Compiles contracts/VibeVaultERC721.sol with 0 errors and saves artifact', async () => {
    const res = compileVibeVault({ writeArtifact: true });
    artifact = res.artifact;
    assert.equal(res.warnings.length, 0, `Expected 0 compiler warnings, got ${res.warnings.length}`);
    assert.ok(fs.existsSync(ARTIFACT_PATH), 'Artifact file must exist on disk');
    assert.ok(artifact.bytecode.startsWith('0x') && artifact.bytecode.length > 200);
    assert.ok(
      artifact.deployedBytecodeSizeBytes < artifact.eip170LimitBytes,
      `Bytecode size ${artifact.deployedBytecodeSizeBytes} exceeds EIP-170 limit`
    );
    console.log(
      `         solc ${artifact.compilerVersion} | bytecode ${artifact.deployedBytecodeSizeBytes} bytes | saved artifacts/VibeVaultERC721.json`
    );
  });

  // 2. Deploy real compiled bytecode on local in-process EVM
  console.log('\nStage 2: Live In-Process EVM Execution (@ethereumjs/vm Cancun)');
  await test('Deploys VibeVaultERC721 with immutable parentInscriptionId and custodyVaultBtcAddress', async () => {
    sandbox = await new VibeVaultEvmSandbox({ artifact, chainId: 8453 }).init();
    const deployReceipt = await sandbox.deployVibeVault({
      name: 'VibeVault: Vibe Coders Genesis',
      symbol: 'VVG',
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
    });
    assert.ok(deployReceipt.contractAddress.startsWith('0x'));

    const onChainVault = await sandbox.callView({ functionName: 'custodyVaultBtcAddress' });
    const onChainParent = await sandbox.callView({ functionName: 'parentInscriptionId' });
    assert.equal(onChainVault, CUSTODY_VAULT_BTC_ADDRESS);
    assert.equal(onChainParent, PARENT_INSCRIPTION_ID);
    console.log(
      `         deployed at ${deployReceipt.contractAddress} (gas: ${deployReceipt.gasUsed})`
    );
  });

  // 3. mintPaired & duplicate inscriptionId guard
  const genesisItem = SAMPLE_GENESIS_ITEMS[0];
  await test('mintPaired binds real Bitcoin inscription ID to Alice; duplicate inscriptionId reverts', async () => {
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
    const mintEvt = mintReceipt.events.find((e) => e.name === 'PairedMinted');
    assert.ok(mintEvt, 'Expected PairedMinted event');
    assert.equal(mintEvt.args.inscriptionId, genesisItem.inscriptionId);

    const owner = await sandbox.callView({
      functionName: 'ownerOf',
      args: [genesisItem.tokenId],
    });
    assert.equal(owner, sandbox.accounts.alice.address);

    // Duplicate inscriptionId on a different tokenId MUST revert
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

    // Non-owner calling mintPaired MUST revert
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'alice',
          functionName: 'mintPaired',
          args: [
            sandbox.accounts.alice.address,
            998,
            SAMPLE_GENESIS_ITEMS[1].inscriptionId,
            'Unauthorized Mint',
            'Genesis Wave 01',
          ],
        }),
      'OwnableUnauthorizedAccount'
    );
  });

  // 4. On-chain tokenURI (zero IPFS)
  await test('tokenURI returns valid base64 JSON with ordinals.com content URL and zero IPFS', async () => {
    const uri = await sandbox.callView({
      functionName: 'tokenURI',
      args: [genesisItem.tokenId],
    });
    assert.ok(uri.startsWith('data:application/json;base64,'), 'Must be base64 data URI');
    assert.ok(!uri.toLowerCase().includes('ipfs'), 'Must contain zero IPFS references');

    const jsonStr = Buffer.from(uri.slice('data:application/json;base64,'.length), 'base64').toString(
      'utf8'
    );
    const meta = JSON.parse(jsonStr);
    assert.equal(meta.name, genesisItem.name);
    assert.equal(meta.image, `https://ordinals.com/content/${genesisItem.inscriptionId}`);
    assert.equal(meta.external_url, 'https://ordvibehq.com');

    const attrMap = new Map(meta.attributes.map((a) => [a.trait_type, a.value]));
    assert.equal(attrMap.get('Bitcoin Inscription ID'), genesisItem.inscriptionId);
    assert.equal(attrMap.get('Parent Inscription'), PARENT_INSCRIPTION_ID);
    assert.equal(attrMap.get('Custody Vault'), CUSTODY_VAULT_BTC_ADDRESS);
    assert.equal(attrMap.get('Tier'), genesisItem.tier);
    assert.equal(attrMap.get('Redeemable'), 'Yes');
  });

  // 5. OpenSea transfer Alice -> Bob removes Alice claim authority
  await test('Transfer Alice -> Bob succeeds; seller Alice calling burnAndClaim REVERTS', async () => {
    await sandbox.sendTx({
      from: 'alice',
      functionName: 'transferFrom',
      args: [sandbox.accounts.alice.address, sandbox.accounts.bob.address, genesisItem.tokenId],
    });

    const newOwner = await sandbox.callView({
      functionName: 'ownerOf',
      args: [genesisItem.tokenId],
    });
    assert.equal(newOwner, sandbox.accounts.bob.address);

    // Seller Alice attempts to burnAndClaim after selling -> MUST revert!
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'alice',
          functionName: 'burnAndClaim',
          args: [genesisItem.tokenId, CUSTODY_VAULT_BTC_ADDRESS],
        }),
      'NotTokenOwnerOrApproved'
    );

    // Random attacker Charlie also cannot claim
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'charlie',
          functionName: 'burnAndClaim',
          args: [genesisItem.tokenId, CUSTODY_VAULT_BTC_ADDRESS],
        }),
      'NotTokenOwnerOrApproved'
    );
  });

  // 6. Invalid BTC addresses strictly revert on-chain
  await test('Bob calling burnAndClaim with invalid BTC addresses strictly REVERTS', async () => {
    const badAddresses = [
      '0x1234567890abcdef1234567890abcdef12345678', // EVM address
      'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', // SegWit v0 (not Taproot)
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl', // 61 chars (wrong length)
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl66', // 63 chars (wrong length)
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dlb', // Invalid Bech32 char 'b'
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl7', // Valid charset, bad BIP-350 checksum!
      '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', // Legacy P2PKH
    ];

    for (const badAddr of badAddresses) {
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

    // Confirm Bob still owns the token untouched after all rejected attempts
    const stillOwner = await sandbox.callView({
      functionName: 'ownerOf',
      args: [genesisItem.tokenId],
    });
    assert.equal(stillOwner, sandbox.accounts.bob.address);
  });

  // 7. Valid Taproot burnAndClaim burns permanently, emits ClaimRequested, locks out replay/transfer/remint
  await test('Bob burnAndClaim with valid Taproot burns ERC-721, emits ClaimRequested, and post-burn ops REVERT', async () => {
    const burnReceipt = await sandbox.sendTx({
      from: 'bob',
      functionName: 'burnAndClaim',
      args: [genesisItem.tokenId, CUSTODY_VAULT_BTC_ADDRESS],
    });

    const claimEvt = burnReceipt.events.find((e) => e.name === 'ClaimRequested');
    assert.ok(claimEvt, 'Expected ClaimRequested event');
    assert.equal(claimEvt.args.tokenId, String(genesisItem.tokenId));
    assert.equal(claimEvt.args.claimant, sandbox.accounts.bob.address);
    assert.equal(claimEvt.args.inscriptionId, genesisItem.inscriptionId);
    assert.equal(claimEvt.args.btcTaprootAddress, CUSTODY_VAULT_BTC_ADDRESS);

    claimEventFromEvm = {
      ...claimEvt.args,
      txHash: burnReceipt.txHash,
      blockNumber: burnReceipt.blockNumber,
      chainId: burnReceipt.chainId,
      contractAddress: sandbox.contractAddress,
    };

    // Verify on-chain ClaimRecord
    const record = await sandbox.callView({
      functionName: 'claims',
      args: [genesisItem.tokenId],
    });
    assert.equal(record.claimant, sandbox.accounts.bob.address);
    assert.equal(record.btcTaprootAddress, CUSTODY_VAULT_BTC_ADDRESS);
    assert.equal(record.inscriptionId, genesisItem.inscriptionId);
    assert.ok(record.timestamp > 0n);

    // Post-burn invariants: ownerOf, second burnAndClaim, transferFrom, tokenURI, and owner re-mint ALL revert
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
          args: [genesisItem.tokenId, CUSTODY_VAULT_BTC_ADDRESS],
        }),
      'ERC721NonexistentToken'
    );
    await expectRevert(
      () =>
        sandbox.sendTx({
          from: 'bob',
          functionName: 'transferFrom',
          args: [sandbox.accounts.bob.address, sandbox.accounts.alice.address, genesisItem.tokenId],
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
            'Re-mint Burned Token Attempt',
            'Genesis Wave 01',
          ],
        }),
      'TokenAlreadyBound'
    );

    const circulating = await sandbox.callView({ functionName: 'circulatingSupply' });
    assert.equal(circulating, 0n);
  });

  await test('Approved operator can call burnAndClaim via _isAuthorized and records operator as claimant', async () => {
    const secondItem = SAMPLE_GENESIS_ITEMS[1];
    await sandbox.sendTx({
      from: 'deployer',
      functionName: 'mintPaired',
      args: [
        sandbox.accounts.alice.address,
        secondItem.tokenId,
        secondItem.inscriptionId,
        secondItem.name,
        secondItem.tier,
      ],
    });
    await sandbox.sendTx({
      from: 'alice',
      functionName: 'approve',
      args: [sandbox.accounts.bob.address, secondItem.tokenId],
    });
    const bobTaproot = 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0';
    const receipt = await sandbox.sendTx({
      from: 'bob',
      functionName: 'burnAndClaim',
      args: [secondItem.tokenId, bobTaproot],
    });
    const evt = receipt.events.find((e) => e.name === 'ClaimRequested');
    assert.ok(evt);
    assert.equal(evt.args.claimant, sandbox.accounts.bob.address);
    assert.equal(evt.args.btcTaprootAddress, bobTaproot);
    await expectRevert(
      () => sandbox.callView({ functionName: 'ownerOf', args: [secondItem.tokenId] }),
      'ERC721NonexistentToken'
    );
  });

  await test('Deploys identically on Robinhood Chain Mainnet (Chain ID 4663) in-process EVM', async () => {
    const rhSandbox = await new VibeVaultEvmSandbox({ artifact, chainId: 4663 }).init();
    const deployReceipt = await rhSandbox.deployVibeVault({
      name: 'VibeVault: Vibe Coders Genesis',
      symbol: 'VVG',
      custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
      parentInscriptionId: PARENT_INSCRIPTION_ID,
    });
    assert.equal(deployReceipt.chainId, 4663);
    const onChainVault = await rhSandbox.callView({ functionName: 'custodyVaultBtcAddress' });
    assert.equal(onChainVault, CUSTODY_VAULT_BTC_ADDRESS);
  });

  // 8. BIP-350 Bech32m Relayer Verification & Idempotent Unsigned PSBT Queue
  console.log('\nStage 3: BIP-350 Bech32m Verifier & Idempotent Claim Relayer');
  await test('bech32m.mjs validates real Taproot addresses and rejects bad checksums, wrong HRP, SegWit v0, and legacy', async () => {
    const okVault = verifyMainnetTaprootAddress(CUSTODY_VAULT_BTC_ADDRESS);
    assert.equal(okVault.valid, true);
    assert.equal(okVault.encoding, 'bech32m');
    assert.equal(okVault.polymodHex, `0x${BECH32M_CONST.toString(16)}`);
    assert.equal(okVault.witnessVersion, 1);
    assert.equal(okVault.xOnlyPubkeyHex.length, 64);
    assert.ok(okVault.scriptPubKeyHex.startsWith('5120') && okVault.scriptPubKeyHex.length === 68);

    // Round-trip encode/decode check
    const reencoded = encodeTaprootAddress(okVault.xOnlyPubkeyHex, 'bc');
    assert.equal(reencoded, CUSTODY_VAULT_BTC_ADDRESS);

    // Reject bad checksum (1 char flip)
    const badChecksum = verifyMainnetTaprootAddress(
      'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl7'
    );
    assert.equal(badChecksum.valid, false);

    // Reject testnet HRP (tb1p...)
    const testnetAddr = encodeTaprootAddress(okVault.xOnlyPubkeyHex, 'tb');
    const wrongHrp = verifyMainnetTaprootAddress(testnetAddr);
    assert.equal(wrongHrp.valid, false);

    // Reject SegWit v0 (Bech32 constant 1)
    assert.equal(
      verifyMainnetTaprootAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').valid,
      false
    );

    // Reject legacy P2PKH
    assert.equal(verifyMainnetTaprootAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa').valid, false);
  });

  await test('ClaimProcessor processes live EVM ClaimRequested event, persists ledger, builds unsigned PSBT, and blocks replay', async () => {
    const tempLedger = path.join(ROOT_DIR, 'relayer', 'state', `test-ledger-${Date.now()}.json`);
    try {
      const processor = new ClaimProcessor({
        custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        parentInscriptionId: PARENT_INSCRIPTION_ID,
        ledgerPath: tempLedger,
        custodyInventory: SAMPLE_GENESIS_ITEMS,
      });

      // Process the exact ClaimRequested event emitted by our in-process EVM
      const result = processor.processClaimEvent(claimEventFromEvm);
      assert.equal(result.accepted, true, `Expected claim to be accepted: ${result.reason}`);
      assert.equal(result.dispatch.status, 'READY_FOR_COLD_SIGN');
      assert.equal(result.dispatch.signingMode, 'UNSIGNED_PSBT_MANIFEST_NO_HOT_KEYS');
      assert.equal(result.dispatch.middlemanFeeBps, 0);
      assert.equal(result.dispatch.destination.btcTaprootAddress, CUSTODY_VAULT_BTC_ADDRESS);
      assert.equal(result.dispatch.destination.polymodHex, '0x2bc830a3');
      assert.equal(result.dispatch.unsignedPsbtTemplate.outputs[0].address, CUSTODY_VAULT_BTC_ADDRESS);
      assert.ok(fs.existsSync(tempLedger), 'Persistent JSON ledger must be written');

      // Duplicate replay on same processor MUST be rejected
      const replay1 = processor.processClaimEvent(claimEventFromEvm);
      assert.equal(replay1.accepted, false);
      assert.equal(replay1.code, 'DUPLICATE_TOKEN_CLAIM');

      // Reload from disk (simulating relayer restart) and attempt duplicate replay -> MUST STILL BE REJECTED!
      const reloadedProcessor = new ClaimProcessor({
        custodyVaultBtcAddress: CUSTODY_VAULT_BTC_ADDRESS,
        parentInscriptionId: PARENT_INSCRIPTION_ID,
        ledgerPath: tempLedger,
        custodyInventory: SAMPLE_GENESIS_ITEMS,
      });
      const replayAfterRestart = reloadedProcessor.processClaimEvent(claimEventFromEvm);
      assert.equal(replayAfterRestart.accepted, false);
      assert.equal(replayAfterRestart.code, 'DUPLICATE_TOKEN_CLAIM');

      // Synthetic event with tampered checksum MUST be rejected by relayer defense-in-depth
      const tampered = reloadedProcessor.processClaimEvent({
        ...claimEventFromEvm,
        tokenId: '2',
        inscriptionId: SAMPLE_GENESIS_ITEMS[1].inscriptionId,
        btcTaprootAddress: 'bc1ptm54csr4aj3uhryneav6afe2k7lgvlkhzma7m8g940vrn9ftle5qds2dl7',
      });
      assert.equal(tampered.accepted, false);
      assert.equal(tampered.code, 'INVALID_TAPROOT_ADDRESS');

      const summary = reloadedProcessor.getAuditSummary();
      assert.equal(summary.hotKeysHeld, false);
      assert.equal(summary.counts.dispatchesQueued, 1);
      assert.equal(summary.counts.remainingInCustody, SAMPLE_GENESIS_ITEMS.length - 1);
      console.log(
        `         queued unsigned dispatch ${result.dispatch.dispatchId} | Sparrow output: ${result.dispatch.sparrowOutputLine}`
      );
    } finally {
      if (fs.existsSync(tempLedger)) {
        fs.unlinkSync(tempLedger);
      }
    }
  });

  console.log('\n====================================================================');
  console.log(` RESULTS: ${passed} passed, ${failed} failed`);
  console.log('====================================================================\n');

  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
