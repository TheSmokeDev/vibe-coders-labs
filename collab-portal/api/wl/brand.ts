import { wlJsonResponse } from '../../server/wl/config.js'
import { portalBrand } from '../../server/wl/brand.js'

export async function GET(): Promise<Response> {
  return wlJsonResponse(portalBrand(), 200)
}
