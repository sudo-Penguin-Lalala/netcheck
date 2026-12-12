/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

import { runDns } from './dns.js?v=38';
import { runPing } from './ping.js?v=38';
import { runTraceroute } from './traceroute.js?v=38';
import { runMtr } from './mtr.js?v=38';
import { runPort } from './port.js?v=38';
import { runRdns } from './rdns.js?v=38';
import { runWhois } from './whois.js?v=38';
import { runHeaders } from './headers.js?v=38';
import { runSsl } from './ssl.js?v=38';
import { runIpLookup } from './ip_lookup.js?v=38';
import { runHttp } from './http.js?v=38';

export const runners = {
  dns: runDns,
  ping: runPing,
  traceroute: runTraceroute,
  mtr: runMtr,
  port: runPort,
  rdns: runRdns,
  whois: runWhois,
  headers: runHeaders,
  ssl: runSsl,
  'ip-lookup': runIpLookup,
  http: runHttp,
};
