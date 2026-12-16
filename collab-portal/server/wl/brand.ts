import { REQUIRED_FOLLOW_ACCOUNTS } from './x-follow.js'

// Only these fields are public.
export function portalBrand() {
  const handle = REQUIRED_FOLLOW_ACCOUNTS[0]
  return {
    projectName: process.env.WL_PROJECT_NAME?.trim().slice(0, 48) || 'Collab Portal',
    requiredFollow: handle ? '@' + handle : null,
    followIntentUrl: handle ? 'https://x.com/intent/follow?screen_name=' + encodeURIComponent(handle) : null,
    followEnabled: Boolean(handle && process.env.TWITTERAPI_IO_KEY?.trim()),
  }
}
