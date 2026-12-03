import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import solc from 'solc';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const ROOT_DIR = path.resolve(__dirname, '..');
export const CONTRACT_PATH = path.join(ROOT_DIR, 'contracts', 'VibeVaultERC721.sol');
export const ARTIFACT_PATH = path.join(ROOT_DIR, 'artifacts', 'VibeVaultERC721.json');

/**
 * Compiles contracts/VibeVaultERC721.sol using solc Standard JSON input
 * with OpenZeppelin import resolution and saves ABI + bytecode to
 * artifacts/VibeVaultERC721.json.
 */
export function compileVibeVault({ writeArtifact = true } = {}) {
  const source = fs.readFileSync(CONTRACT_PATH, 'utf8');
  const contractFileName = 'contracts/VibeVaultERC721.sol';

  const standardInput = {
    language: 'Solidity',
    sources: {
      [contractFileName]: {
        content: source,
      },
    },
    settings: {
      evmVersion: 'cancun',
      optimizer: {
        enabled: true,
        runs: 200,
      },
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'],
        },
      },
    },
  };

  function findImports(importPath) {
    const candidates = [
      path.join(ROOT_DIR, 'node_modules', importPath),
      path.join(ROOT_DIR, 'contracts', importPath),
      path.join(ROOT_DIR, importPath),
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        return { contents: fs.readFileSync(candidate, 'utf8') };
      }
    }
    return { error: `Import file not found: ${importPath}` };
  }

  const rawOutput = solc.compile(JSON.stringify(standardInput), { import: findImports });
  const output = JSON.parse(rawOutput);

  const diagnostics = output.errors || [];
  const errors = diagnostics.filter((d) => d.severity === 'error');
  const warnings = diagnostics.filter((d) => d.severity === 'warning');

  if (errors.length > 0) {
    const formatted = errors.map((e) => e.formattedMessage || e.message).join('\n');
    throw new Error(`Solidity compilation failed with ${errors.length} error(s):\n${formatted}`);
  }

  const compiled = output.contracts?.[contractFileName]?.VibeVaultERC721;
  if (!compiled || !compiled.evm?.bytecode?.object) {
    throw new Error('Compiled VibeVaultERC721 bytecode missing from solc output');
  }

  const bytecode = `0x${compiled.evm.bytecode.object}`;
  const deployedBytecode = `0x${compiled.evm.deployedBytecode.object}`;
  const deployedBytecodeSizeBytes = compiled.evm.deployedBytecode.object.length / 2;

  const artifact = {
    contractName: 'VibeVaultERC721',
    sourcePath: contractFileName,
    compilerVersion: solc.version(),
    evmVersion: 'cancun',
    optimizer: { enabled: true, runs: 200 },
    compiledAt: new Date().toISOString(),
    deployedBytecodeSizeBytes,
    eip170LimitBytes: 24576,
    abi: compiled.abi,
    bytecode,
    deployedBytecode,
  };

  if (writeArtifact) {
    fs.mkdirSync(path.dirname(ARTIFACT_PATH), { recursive: true });
    fs.writeFileSync(ARTIFACT_PATH, JSON.stringify(artifact, null, 2) + '\n', 'utf8');
  }

  return { artifact, warnings };
}

export function loadOrCompileArtifact() {
  if (fs.existsSync(ARTIFACT_PATH)) {
    const artifactStat = fs.statSync(ARTIFACT_PATH);
    const sourceStat = fs.statSync(CONTRACT_PATH);
    if (artifactStat.mtimeMs >= sourceStat.mtimeMs) {
      return JSON.parse(fs.readFileSync(ARTIFACT_PATH, 'utf8'));
    }
  }
  return compileVibeVault({ writeArtifact: true }).artifact;
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  const { artifact, warnings } = compileVibeVault({ writeArtifact: true });
  console.log(
    `Compiled ${artifact.contractName} with solc ${artifact.compilerVersion} (${artifact.deployedBytecodeSizeBytes} / ${artifact.eip170LimitBytes} bytes, ${warnings.length} warnings)`
  );
  console.log(`Saved artifact to ${ARTIFACT_PATH}`);
}
