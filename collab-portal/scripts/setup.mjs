// Manage the local settings file without logging values or accepting secrets in argv.
import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { parseEnv } from 'node:util'

process.chdir(fileURLToPath(new URL('../', import.meta.url)))
const file = '.env.local'
const secrets = ['WL_ADMIN_SECRET', 'WL_HMAC_SECRET', 'BLOB_READ_WRITE_TOKEN', 'TWITTERAPI_IO_KEY']
const labels = ['WL_PROJECT_NAME', 'WL_REQUIRED_FOLLOW_ACCOUNT', 'WL_BASE_URL']
const [action = 'status', key, input] = process.argv.slice(2)
function fail(message) {
  console.error(message)
  process.exit(1)
}

function load(path) {
  if (!existsSync(path)) return ''
  const stat = lstatSync(path)
  if (!stat.isFile() || stat.nlink !== 1) fail('Expected a regular settings file. No changes made.')
  return readFileSync(path, 'utf8')
}

function valid(key, value) {
  if (!value || /[\r\n\0]/.test(value)) return false
  if (key === 'WL_PROJECT_NAME') return value.trim().length > 0 && value.length <= 48 && value !== 'Your Project'
  if (key === 'WL_REQUIRED_FOLLOW_ACCOUNT') return /^[a-z0-9_]{1,15}$/i.test(value) && value !== 'YourProjectX'
  if (key === 'WL_BASE_URL') return URL.canParse(value) && value.startsWith('https://') && new URL(value).origin === value.replace(/\/$/, '')
  if (key === 'WL_ADMIN_SECRET' || key === 'WL_HMAC_SECRET') return value.length >= 32
  return true
}

function main() {
  if (!['init', 'generate', 'status', 'set', 'private'].includes(action)) fail('Use init, status, generate, set or private.')
  if (!/^\.env\.\*$/m.test(load('.gitignore'))) fail('Restore the kit .gitignore before setting up credentials.')
  if (action !== 'status' && !existsSync(file)) {
    const blank = load('.env.example').replace(/^([A-Z_]+)=.*$/gm, '$1=')
    if (!blank) fail('Restore .env.example first.')
    writeFileSync(file, blank, { flag: 'wx', mode: 0o600 })
  }
  const original = load(file)
  let text = original
  const settings = { ...parseEnv(load('.env')), ...parseEnv(original) }
  function put(k, value) {
    if (settings[k]?.trim()) fail(k + ' is already set. Edit it locally to replace it.')
    if (!valid(k, value) || /["\\]/.test(value)) fail('Check the format of ' + k + ' in your local file.')
    const blank = new RegExp('^' + k + '=[ \\t]*$', 'm')
    const entry = k + '="' + value + '"'
    if (blank.test(text)) text = text.replace(blank, () => entry)
    else text += '\n' + entry + '\n'
    settings[k] = value
  }
  if (action === 'generate') {
    for (const k of ['WL_HMAC_SECRET', 'WL_ADMIN_SECRET']) {
      if (!settings[k]?.trim()) put(k, randomBytes(32).toString('hex'))
    }
  }
  if (action === 'set') {
    if (!labels.includes(key) || !input) fail('Only the public name, handle and HTTPS origin can go on the command line.')
    put(key, key === 'WL_REQUIRED_FOLLOW_ACCOUNT' ? input.trim().replace(/^@/, '') : input.trim())
  }
  if (action === 'private') {
    if (!secrets.includes(key) || !input) fail('Use a supported key and the private prompt file path.')
    // Read the one-use prompt file only in this command. Never print its contents.
    put(key, readFileSync(input, 'utf8').trim())
  }
  if (text !== original) {
    if (process.platform !== 'win32') chmodSync(file, 0o600)
    writeFileSync(file, text, { mode: 0o600 })
  }
  console.log('Local settings only. No values shown. Hosting settings are separate.')
  for (const k of [...labels, ...secrets]) {
    const val = settings[k]?.trim()
    const status = !val ? 'empty' : valid(k, val) ? 'set' : 'check format'
    console.log(k + '  ' + status)
  }
  if (settings.WL_ADMIN_SECRET && settings.WL_ADMIN_SECRET === settings.WL_HMAC_SECRET)
    console.log('Use different admin and signing secrets before deploying.')
}

try { main() } catch { fail('Could not read or write the local settings. Check the file in your editor.') }
