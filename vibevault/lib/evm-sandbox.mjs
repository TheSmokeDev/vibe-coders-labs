import { createVM, runTx } from '@ethereumjs/vm';
import { createBlock } from '@ethereumjs/block';
import { createCustomCommon, Mainnet, Hardfork } from '@ethereumjs/common';
import { createLegacyTx } from '@ethereumjs/tx';
import {
  createAccount,
  createAddressFromPrivateKey,
  createAddressFromString,
  hexToBytes,
  bytesToHex,
} from '@ethereumjs/util';
import { Interface, AbiCoder, getAddress } from 'ethers';

/**
 * Deterministic local sandbox private keys (strictly for in-process EVM testing).
 * NEVER fund or use these keys on any public network.
 */
const SANDBOX_KEYS = {
  deployer: '0x1111111111111111111111111111111111111111111111111111111111111111',
  alice: '0x2222222222222222222222222222222222222222222222222222222222222222',
  bob: '0x3333333333333333333333333333333333333333333333333333333333333333',
  charlie: '0x4444444444444444444444444444444444444444444444444444444444444444',
};

export class EvmRevertError extends Error {
  constructor({ errorName, args, reason, rawReturnHex, txHash, gasUsed }) {
    super(reason || errorName || 'EVM execution reverted');
    this.name = 'EvmRevertError';
    this.errorName = errorName || 'Revert';
    this.args = args || [];
    this.reason = reason || this.message;
    this.rawReturnHex = rawReturnHex || '0x';
    this.txHash = txHash || null;
    this.gasUsed = gasUsed || 0n;
  }
}

/**
 * Real in-process Ethereum Virtual Machine runner built on @ethereumjs/vm (Cancun hardfork).
 * Executes actual compiled Solidity bytecode and decodes real custom errors and EVM logs.
 */
export class VibeVaultEvmSandbox {
  constructor({ artifact, chainId = 8453 }) {
    this.artifact = artifact;
    this.chainId = Number(chainId);
    this.iface = new Interface(artifact.abi);
    this.abiCoder = AbiCoder.defaultAbiCoder();
    this.common = null;
    this.vm = null;
    this.accounts = {};
    this.contractAddress = null;
    this.blockNumber = 1000n;
    this.blockTimestamp = BigInt(Math.floor(Date.now() / 1000));
    this.txHistory = [];
  }

  async init() {
    this.common = createCustomCommon({ chainId: this.chainId }, Mainnet, {
      hardfork: Hardfork.Cancun,
    });
    this.vm = await createVM({ common: this.common });

    const initialBalance = 100n * 10n ** 18n;
    for (const [label, pkHex] of Object.entries(SANDBOX_KEYS)) {
      const privateKey = hexToBytes(pkHex);
      const evmAddress = createAddressFromPrivateKey(privateKey);
      await this.vm.stateManager.putAccount(
        evmAddress,
        createAccount({ balance: initialBalance, nonce: 0n })
      );
      this.accounts[label] = {
        label,
        privateKey,
        evmAddress,
        address: getAddress(evmAddress.toString()),
      };
    }

    return this;
  }

  _nextBlock() {
    this.blockNumber += 1n;
    const now = BigInt(Math.floor(Date.now() / 1000));
    this.blockTimestamp = now > this.blockTimestamp ? now : this.blockTimestamp + 2n;
    return createBlock(
      {
        header: {
          number: this.blockNumber,
          timestamp: this.blockTimestamp,
          gasLimit: 30_000_000n,
          baseFeePerGas: 1_000_000_000n,
        },
      },
      { common: this.common }
    );
  }

  _resolveActor(actor) {
    if (typeof actor === 'string' && Object.hasOwn(this.accounts, actor)) {
      return this.accounts[actor];
    }
    if (actor && actor.privateKey && actor.evmAddress) {
      return actor;
    }
    throw new Error(`Unknown EVM sandbox actor: ${String(actor)}`);
  }

  _decodeRevert(returnValue) {
    const rawReturnHex =
      returnValue && returnValue.length > 0 ? bytesToHex(returnValue) : '0x';
    if (!returnValue || returnValue.length < 4) {
      return {
        errorName: 'Revert',
        args: [],
        reason: 'EVM execution reverted without custom error data',
        rawReturnHex,
      };
    }

    try {
      const parsed = this.iface.parseError(rawReturnHex);
      if (parsed) {
        const argsList = parsed.args ? [...parsed.args].map((a) => (typeof a === 'bigint' ? a.toString() : String(a))) : [];
        const formattedArgs = argsList.length > 0 ? `(${argsList.join(', ')})` : '()';
        return {
          errorName: parsed.name,
          args: argsList,
          reason: `${parsed.name}${formattedArgs}`,
          rawReturnHex,
        };
      }
    } catch {
      // Fall through to standard Error(string) / Panic(uint256)
    }

    if (rawReturnHex.startsWith('0x08c379a0')) {
      try {
        const [msg] = this.abiCoder.decode(['string'], `0x${rawReturnHex.slice(10)}`);
        return { errorName: 'Error', args: [msg], reason: msg, rawReturnHex };
      } catch {
        // ignore
      }
    }

    if (rawReturnHex.startsWith('0x4e487b71')) {
      try {
        const [code] = this.abiCoder.decode(['uint256'], `0x${rawReturnHex.slice(10)}`);
        return {
          errorName: 'Panic',
          args: [code.toString()],
          reason: `Panic(0x${code.toString(16)})`,
          rawReturnHex,
        };
      } catch {
        // ignore
      }
    }

    return {
      errorName: 'UnknownCustomError',
      args: [],
      reason: `Reverted with selector ${rawReturnHex.slice(0, 10)}`,
      rawReturnHex,
    };
  }

  _parseLogs(rawLogs = []) {
    const events = [];
    for (const log of rawLogs) {
      const [addrBytes, topicBytesArr, dataBytes] = log;
      const address = getAddress(bytesToHex(addrBytes));
      const topics = topicBytesArr.map((t) => bytesToHex(t));
      const data = bytesToHex(dataBytes);
      try {
        const parsed = this.iface.parseLog({ topics, data });
        if (parsed) {
          const namedArgs = {};
          parsed.fragment.inputs.forEach((input, idx) => {
            const val = parsed.args[idx];
            namedArgs[input.name] = typeof val === 'bigint' ? val.toString() : val;
          });
          events.push({
            name: parsed.name,
            address,
            args: namedArgs,
          });
        }
      } catch {
        // Ignore unrecognized logs
      }
    }
    return events;
  }

  async deployVibeVault({
    name = 'VibeVault: Vibe Coders Genesis',
    symbol = 'VVG',
    custodyVaultBtcAddress,
    parentInscriptionId,
    maxSupply = 3000,
    initialOwner = null,
    from = 'deployer',
  }) {
    const actor = this._resolveActor(from);
    const ownerAddress = initialOwner || actor.address;
    const encodedArgs = this.iface.encodeDeploy([
      name,
      symbol,
      custodyVaultBtcAddress,
      parentInscriptionId,
      BigInt(maxSupply),
      ownerAddress,
    ]);
    const deployDataHex = `${this.artifact.bytecode}${encodedArgs.slice(2)}`;

    const acct = await this.vm.stateManager.getAccount(actor.evmAddress);
    const block = this._nextBlock();
    const tx = createLegacyTx(
      {
        nonce: acct.nonce,
        gasPrice: 1_000_000_000n,
        gasLimit: 8_000_000n,
        data: hexToBytes(deployDataHex),
      },
      { common: this.common }
    ).sign(actor.privateKey);

    const txHash = bytesToHex(tx.hash());
    const result = await runTx(this.vm, { tx, block, skipBalance: false });

    if (result.execResult.exceptionError) {
      const decoded = this._decodeRevert(result.execResult.returnValue);
      throw new EvmRevertError({
        ...decoded,
        txHash,
        gasUsed: result.totalGasSpent,
      });
    }

    if (!result.createdAddress) {
      throw new Error('Contract deployment did not produce a createdAddress');
    }

    this.contractAddress = getAddress(result.createdAddress.toString());
    const events = this._parseLogs(result.execResult.logs);

    const receipt = {
      type: 'DEPLOY',
      txHash,
      from: actor.address,
      fromLabel: actor.label,
      contractAddress: this.contractAddress,
      chainId: this.chainId,
      blockNumber: Number(block.header.number),
      timestamp: Number(block.header.timestamp),
      gasUsed: result.totalGasSpent.toString(),
      events,
    };
    this.txHistory.push(receipt);
    return receipt;
  }

  async sendTx({ from, functionName, args = [] }) {
    if (!this.contractAddress) {
      throw new Error('Contract not deployed yet');
    }

    const actor = this._resolveActor(from);
    const calldataHex = this.iface.encodeFunctionData(functionName, args);
    const acct = await this.vm.stateManager.getAccount(actor.evmAddress);
    const block = this._nextBlock();

    const tx = createLegacyTx(
      {
        nonce: acct.nonce,
        gasPrice: 1_000_000_000n,
        gasLimit: 4_000_000n,
        to: createAddressFromString(this.contractAddress),
        data: hexToBytes(calldataHex),
      },
      { common: this.common }
    ).sign(actor.privateKey);

    const txHash = bytesToHex(tx.hash());
    const result = await runTx(this.vm, { tx, block, skipBalance: false });

    if (result.execResult.exceptionError) {
      const decoded = this._decodeRevert(result.execResult.returnValue);
      throw new EvmRevertError({
        ...decoded,
        txHash,
        gasUsed: result.totalGasSpent,
      });
    }

    const events = this._parseLogs(result.execResult.logs);
    const receipt = {
      type: functionName,
      txHash,
      from: actor.address,
      fromLabel: actor.label,
      to: this.contractAddress,
      chainId: this.chainId,
      blockNumber: Number(block.header.number),
      timestamp: Number(block.header.timestamp),
      gasUsed: result.totalGasSpent.toString(),
      events,
    };
    this.txHistory.push(receipt);
    return receipt;
  }

  async callView({ functionName, args = [], from = 'deployer' }) {
    if (!this.contractAddress) {
      throw new Error('Contract not deployed yet');
    }

    const actor = this._resolveActor(from);
    const calldataHex = this.iface.encodeFunctionData(functionName, args);
    const block = createBlock(
      {
        header: {
          number: this.blockNumber,
          timestamp: this.blockTimestamp,
          gasLimit: 30_000_000n,
          baseFeePerGas: 1_000_000_000n,
        },
      },
      { common: this.common }
    );

    const res = await this.vm.evm.runCall({
      to: createAddressFromString(this.contractAddress),
      caller: actor.evmAddress,
      data: hexToBytes(calldataHex),
      gasLimit: 4_000_000n,
      block,
      isStatic: true,
    });

    if (res.execResult.exceptionError) {
      const decoded = this._decodeRevert(res.execResult.returnValue);
      throw new EvmRevertError({
        ...decoded,
        gasUsed: res.execResult.executionGasUsed,
      });
    }

    const returnHex = bytesToHex(res.execResult.returnValue);
    const decoded = this.iface.decodeFunctionResult(functionName, returnHex);
    return decoded.length === 1 ? decoded[0] : decoded;
  }
}
