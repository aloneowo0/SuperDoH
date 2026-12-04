import { connect as cfConnect } from 'cloudflare:sockets';
import type { ConnectFn, ProbeSocket, SocketConnectionOptions, SocketTarget } from '../types.js';

/** Cloudflare Workers (`workerd`) TCP socket connector backed by `cloudflare:sockets`. */
export const workerdConnect: ConnectFn = (
  target: SocketTarget,
  options?: SocketConnectionOptions,
): ProbeSocket => cfConnect(target, options);
