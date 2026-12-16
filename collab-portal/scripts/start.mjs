// Run from a downloaded kit or from a project skill installed by the skills CLI.
import { cpSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'
import { spawnSync } from 'node:child_process'

const source = dirname(dirname(fileURLToPath(import.meta.url)))
const name = '@vibe-coders-labs/collab-portal'

function isKit(dir) {
  try {
    return JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).name === name &&
      existsSync(join(dir, 'scripts/dev-collab-drop-server.ts'))
  } catch {
    return false
  }
}

function fail(message) {
  console.error(message)
  process.exit(1)
}

const [major, minor] = process.versions.node.split('.').map(Number)
if (major < 22 || (major === 22 && minor < 13)) fail('Install Node.js 22.13 or newer with npm, then try again.')

// Keep user edits and private settings outside the agent's replaceable skill folder.
const here = resolve('.')
const app = isKit(here) ? here : join(here, 'collab-portal')
if (basename(dirname(app)) === 'skills') fail('Run this from your project folder, outside the skills directory.')
if (!existsSync(app)) {
  if (!isKit(source)) fail('The skill package is incomplete. Reinstall from TheSmokeDev/vibe-coders-labs/collab-portal.')
  mkdirSync(app)
  const files = [
    '.gitignore', '.env.example', 'README.md', 'LICENSE', 'package.json', 'package-lock.json',
    'tsconfig.json', 'vercel.json', 'api', 'server', 'public', 'scripts',
  ]
  for (const file of files) {
    cpSync(join(source, file), join(app, file), {
      recursive: true, errorOnExist: true, force: false,
      filter: from => !from.endsWith('.json') || !from.includes(join('wl', 'data')) || from.endsWith('.example.json'),
    })
  }
} else if (!isKit(app)) {
  fail('There is already a different collab-portal folder here. Choose an empty project folder and try again.')
}
if (!existsSync(join(app, '.gitignore'))) fail('Missing .gitignore. Restore the kit before adding private settings.')
process.chdir(app)
console.log('Using ' + app)
if (process.argv.includes('--prepare-only')) process.exit(0)

function npm(...args) {
  // All arguments are fixed here. No user input goes through the Windows command shell.
  const win = process.platform === 'win32'
  const res = spawnSync(win ? 'npm.cmd' : 'npm', args, { shell: win, stdio: 'inherit' })
  if (res.error) fail('Could not run npm. Install Node.js with npm and try again.')
  if (res.status !== 0) process.exit(res.status ?? 1)
}

if (!existsSync('node_modules')) {
  console.log('Installing the demo dependencies…')
  npm('ci', '--ignore-scripts', '--no-audit', '--no-fund', '--include=dev')
}
console.log('Checking the portal with sample winners…')
npm('run', 'check')
if (process.argv.includes('--check-only')) process.exit(0)

// Use an available local port. Stay in this process so stopping the skill stops the server.
process.argv = [process.execPath, join(app, 'scripts/dev-collab-drop-server.ts'), '0']
const { register } = createRequire(join(app, 'package.json'))('tsx/esm/api')
register()
await import(pathToFileURL(process.argv[1]).href)
