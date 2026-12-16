import {
  sanitizeWlErrorCode,
  verifyWlAdminBearer,
  wlJsonResponse,
} from '../../server/wl/config.js'
import { listAllCollabDrops } from '../../server/wl/collab-store.js'

export async function GET(request: Request): Promise<Response> {
  if (!verifyWlAdminBearer(request.headers.get('authorization'))) {
    return wlJsonResponse({ error: 'UNAUTHORIZED' }, 401)
  }

  try {
    const { records, btcWallets, evmWallets, warnings } = await listAllCollabDrops()
    return wlJsonResponse(
      {
        exportedAtIso: new Date().toISOString(),
        type: 'collabs',
        dropCount: records.length,
        totalCleanBtc: btcWallets.length,
        totalCleanEvm: evmWallets.length,
        btcWallets,
        evmWallets,
        warnings,
        records,
      },
      200,
    )
  } catch (err) {
    return wlJsonResponse({ error: sanitizeWlErrorCode(err, 'WL_STORE_UNAVAILABLE') }, 503)
  }
}

export async function POST(): Promise<Response> {
  return wlJsonResponse({ error: 'METHOD_NOT_ALLOWED' }, 405)
}
