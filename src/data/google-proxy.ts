/**
 * Precompiled Cealing-Host Google & YouTube proxy routing rules.
 * Generated on demand by scripts/sync-data.mjs — committed for zero-network builds.
 */

import type { StaticAddressRule } from '../types.js';

export const GOOGLE_PROXY_RULES: readonly StaticAddressRule[] = [
  {
    domains: ['gemini.google.com', 'geminiweb-pa.clients6.google.com'],
    ips: ['47.102.115.14'],
  },
  {
    domains: ['google', 'google.com', 'gstatic.com', 'youtube.com', 'youtu.be', '.ggpht.com', 'i.ytimg.com', 'youtube-nocookie.com', 'blogger.com', 'android.com', 'googlevideo.com', 'yt3.ggpht.com', 'ytimg.com', 'gvt1.com', 'gvt2.com', 'gvt3.com', 'video.google.com', 'doubleclick.net', 'googleadservices.com', 'googlesyndication.com', 'google.com.hk', 'google.cn', 'google.co.jp', 'googleusercontent.com', 'gmail.com'],
    ips: ['google.spacetime.cc.cd'],
  },
];

export const GOOGLE_MATCH_DOMAINS: readonly string[] = [
  'gemini.google.com', 'geminiweb-pa.clients6.google.com', 'google', 'google.com',
  'gstatic.com', 'youtube.com', 'youtu.be', '.ggpht.com',
  'i.ytimg.com', 'youtube-nocookie.com', 'blogger.com', 'android.com',
  'googlevideo.com', 'yt3.ggpht.com', 'ytimg.com', 'gvt1.com',
  'gvt2.com', 'gvt3.com', 'video.google.com', 'doubleclick.net',
  'googleadservices.com', 'googlesyndication.com', 'google.com.hk', 'google.cn',
  'google.co.jp', 'googleusercontent.com', 'gmail.com',
];
