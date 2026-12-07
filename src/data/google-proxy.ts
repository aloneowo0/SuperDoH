/**
 * Precompiled Cealing-Host Google & YouTube proxy routing rules.
 * Generated on demand by scripts/sync-data.mjs — committed for zero-network builds.
 */

import type { GoogleProxyRule } from '../types.js';

export const YOUTUBE_GGC_DOMAINS: readonly string[] = [
  'googlevideo.com', 'c.youtube.com',
];

export const YOUTUBE_HYBRID_DOMAINS: readonly string[] = [
  'youtube.com', 'youtube.com.hk', 'youtube.com.tw', 'youtube-nocookie.com',
  'youtubei.googleapis.com', 'i.ytimg.com', 'ytimg.l.google.com', 'yt3.ggpht.com',
  'youtu.be', 'yt.be', 'g.co', 'goo.gl',
  'gcr.io', 'web.dev', 'translate.goog', 'usercontent.goog',
  'pki.goog',
];

export const GOOGLE_RELAY_DOMAINS: readonly string[] = [
  'gemini.google.com', 'geminiweb-pa.clients6.google.com', '=google.com', '=google.com.hk',
  'www.google.com', 'encrypted.google.com', 'suggestqueries.google.com', 'accounts.google.com',
  'mail.google.com', 'gmail.com', 'drive.google.com', 'docs.google.com',
  'sites.google.com', 'groups.google.com', 'plus.google.com', 'earth.google.com',
  'play.google.com', 'scholar.l.google.com', 'pki-goog.l.google.com', 'google.co.jp',
  'google.com.tw', 'google.com.sg', 'google.co.kr', 'google.co.uk',
  'google.de', 'google.fr', 'google.ca', 'google.com.au',
  'google.ru', 'google.co.in', 'google.com.br', 'google.com.my',
  'google.com.ph', 'google.com.vn', 'google.co.th', 'google.co.id',
  'scholar.google.com.tw', 'scholar.google.co.jp', 'dns.google', 'webcache.googleusercontent.com',
  'appspot.com', 'blogger.com', 'blogspot.com', 'blogspot.hk',
  'blogspot.jp', 'blogspot.tw', 'tenor.com', 'waze.com',
  'panoramio.com', 'gemini.google', 'bard.google.com', 'geminiweb-pa.clients.google.com',
  'aistudio.google.com', 'makersuite.google.com', 'alkalimakersuite-pa.clients6.google.com', 'alkalicore-pa.clients6.google.com',
  'webchannel-alkalimakersuite-pa.clients6.google.com', 'appsgenaiserver-pa.clients6.google.com', 'appsgenaiserver-pa.clients.google.com', 'appsgenaiserver-pa.googleapis.com',
  'generativelanguage.googleapis.com', 'geller-pa.googleapis.com', 'proactivebackend-pa.googleapis.com', 'robinfrontend-pa.googleapis.com',
  'aisandbox-pa.googleapis.com', 'notebooklm.google.com', 'notebook.google.com', 'notebooklm.google',
  'notebook.google', 'notebooklm-pa.googleapis.com', 'notebooklm.googleapis.com', 'labstailwind.pa.googleapis.com',
  'jules.google.com', 'jules.google', 'labs.google.com', 'labs.google',
  'flow.google.com', 'flow.google', 'opal.google.com', 'ai.google.dev',
  'ai.studio', 'cloudaicompanion.googleapis.com', 'cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com',
  'aicode.googleapis.com', 'aida.googleapis.com',
];

export const GOOGLE_DIRECT_DOMAINS: readonly string[] = [
  'google.com', 'gstatic.com', 'ggpht.com', 'android.com',
  'google.com.hk', 'googleapis.com', 'googleusercontent.com', 'ytimg.com',
  'youtubekids.com', 'youtubegaming.com', 'youtubeeducation.com', 'withyoutube.com',
  'youtube.co.jp', 'youtube.co.uk', 'youtube.ca', 'youtube.de',
  'xn--ngstr-lra8j.com', 'googlesource.com', 'chromium.org', 'chrome.com',
  'golang.org', 'pkg.dev', 'tensorflow.org', 'bazel.build',
  'run.app', 'g.dev', 'domains.google', 'research.google',
  'about.google', 'recaptcha.net', 'redirector.gvt1.com', 'gvt2.com',
  'doubleclick.net', 'googletagmanager.com', 'google-analytics.com', 'googlesyndication.com',
  'googleadservices.com',
];

export const GOOGLE_PROXY_RULES: readonly GoogleProxyRule[] = [
  {
    domains: ['youtube.com', 'youtube.com.hk', 'youtube.com.tw', 'youtube-nocookie.com', 'youtubei.googleapis.com', 'i.ytimg.com', 'ytimg.l.google.com', 'yt3.ggpht.com', 'youtu.be', 'yt.be', 'g.co', 'goo.gl', 'gcr.io', 'web.dev', 'translate.goog', 'usercontent.goog', 'pki.goog'],
    ips: ['8.137.102.117', '47.102.115.14'],
    v6Ips: ['google.spacetime.cc.cd'],
    v4Only: false,
    h3Ipv6OnlyHint: true,
  },
  {
    domains: ['gemini.google.com', 'geminiweb-pa.clients6.google.com', '=google.com', '=google.com.hk', 'www.google.com', 'encrypted.google.com', 'suggestqueries.google.com', 'accounts.google.com', 'mail.google.com', 'gmail.com', 'drive.google.com', 'docs.google.com', 'sites.google.com', 'groups.google.com', 'plus.google.com', 'earth.google.com', 'play.google.com', 'scholar.l.google.com', 'pki-goog.l.google.com', 'google.co.jp', 'google.com.tw', 'google.com.sg', 'google.co.kr', 'google.co.uk', 'google.de', 'google.fr', 'google.ca', 'google.com.au', 'google.ru', 'google.co.in', 'google.com.br', 'google.com.my', 'google.com.ph', 'google.com.vn', 'google.co.th', 'google.co.id', 'scholar.google.com.tw', 'scholar.google.co.jp', 'dns.google', 'webcache.googleusercontent.com', 'appspot.com', 'blogger.com', 'blogspot.com', 'blogspot.hk', 'blogspot.jp', 'blogspot.tw', 'tenor.com', 'waze.com', 'panoramio.com', 'gemini.google', 'bard.google.com', 'geminiweb-pa.clients.google.com', 'aistudio.google.com', 'makersuite.google.com', 'alkalimakersuite-pa.clients6.google.com', 'alkalicore-pa.clients6.google.com', 'webchannel-alkalimakersuite-pa.clients6.google.com', 'appsgenaiserver-pa.clients6.google.com', 'appsgenaiserver-pa.clients.google.com', 'appsgenaiserver-pa.googleapis.com', 'generativelanguage.googleapis.com', 'geller-pa.googleapis.com', 'proactivebackend-pa.googleapis.com', 'robinfrontend-pa.googleapis.com', 'aisandbox-pa.googleapis.com', 'notebooklm.google.com', 'notebook.google.com', 'notebooklm.google', 'notebook.google', 'notebooklm-pa.googleapis.com', 'notebooklm.googleapis.com', 'labstailwind.pa.googleapis.com', 'jules.google.com', 'jules.google', 'labs.google.com', 'labs.google', 'flow.google.com', 'flow.google', 'opal.google.com', 'ai.google.dev', 'ai.studio', 'cloudaicompanion.googleapis.com', 'cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com', 'aicode.googleapis.com', 'aida.googleapis.com'],
    ips: ['8.137.102.117', '47.102.115.14'],
    v4Only: true,
  },
  {
    domains: ['google.com', 'gstatic.com', 'ggpht.com', 'android.com', 'google.com.hk', 'googleapis.com', 'googleusercontent.com', 'ytimg.com', 'youtubekids.com', 'youtubegaming.com', 'youtubeeducation.com', 'withyoutube.com', 'youtube.co.jp', 'youtube.co.uk', 'youtube.ca', 'youtube.de', 'xn--ngstr-lra8j.com', 'googlesource.com', 'chromium.org', 'chrome.com', 'golang.org', 'pkg.dev', 'tensorflow.org', 'bazel.build', 'run.app', 'g.dev', 'domains.google', 'research.google', 'about.google', 'recaptcha.net', 'redirector.gvt1.com', 'gvt2.com', 'doubleclick.net', 'googletagmanager.com', 'google-analytics.com', 'googlesyndication.com', 'googleadservices.com'],
    ips: ['google.spacetime.cc.cd'],
    v4Only: false,
  },
];

export const GOOGLE_MATCH_DOMAINS: readonly string[] = [
  'youtube.com', 'youtube.com.hk', 'youtube.com.tw', 'youtube-nocookie.com',
  'youtubei.googleapis.com', 'i.ytimg.com', 'ytimg.l.google.com', 'yt3.ggpht.com',
  'youtu.be', 'yt.be', 'g.co', 'goo.gl',
  'gcr.io', 'web.dev', 'translate.goog', 'usercontent.goog',
  'pki.goog', 'gemini.google.com', 'geminiweb-pa.clients6.google.com', '=google.com',
  '=google.com.hk', 'www.google.com', 'encrypted.google.com', 'suggestqueries.google.com',
  'accounts.google.com', 'mail.google.com', 'gmail.com', 'drive.google.com',
  'docs.google.com', 'sites.google.com', 'groups.google.com', 'plus.google.com',
  'earth.google.com', 'play.google.com', 'scholar.l.google.com', 'pki-goog.l.google.com',
  'google.co.jp', 'google.com.tw', 'google.com.sg', 'google.co.kr',
  'google.co.uk', 'google.de', 'google.fr', 'google.ca',
  'google.com.au', 'google.ru', 'google.co.in', 'google.com.br',
  'google.com.my', 'google.com.ph', 'google.com.vn', 'google.co.th',
  'google.co.id', 'scholar.google.com.tw', 'scholar.google.co.jp', 'dns.google',
  'webcache.googleusercontent.com', 'appspot.com', 'blogger.com', 'blogspot.com',
  'blogspot.hk', 'blogspot.jp', 'blogspot.tw', 'tenor.com',
  'waze.com', 'panoramio.com', 'gemini.google', 'bard.google.com',
  'geminiweb-pa.clients.google.com', 'aistudio.google.com', 'makersuite.google.com', 'alkalimakersuite-pa.clients6.google.com',
  'alkalicore-pa.clients6.google.com', 'webchannel-alkalimakersuite-pa.clients6.google.com', 'appsgenaiserver-pa.clients6.google.com', 'appsgenaiserver-pa.clients.google.com',
  'appsgenaiserver-pa.googleapis.com', 'generativelanguage.googleapis.com', 'geller-pa.googleapis.com', 'proactivebackend-pa.googleapis.com',
  'robinfrontend-pa.googleapis.com', 'aisandbox-pa.googleapis.com', 'notebooklm.google.com', 'notebook.google.com',
  'notebooklm.google', 'notebook.google', 'notebooklm-pa.googleapis.com', 'notebooklm.googleapis.com',
  'labstailwind.pa.googleapis.com', 'jules.google.com', 'jules.google', 'labs.google.com',
  'labs.google', 'flow.google.com', 'flow.google', 'opal.google.com',
  'ai.google.dev', 'ai.studio', 'cloudaicompanion.googleapis.com', 'cloudcode-pa.googleapis.com',
  'daily-cloudcode-pa.googleapis.com', 'aicode.googleapis.com', 'aida.googleapis.com', 'google.com',
  'gstatic.com', 'ggpht.com', 'android.com', 'google.com.hk',
  'googleapis.com', 'googleusercontent.com', 'ytimg.com', 'youtubekids.com',
  'youtubegaming.com', 'youtubeeducation.com', 'withyoutube.com', 'youtube.co.jp',
  'youtube.co.uk', 'youtube.ca', 'youtube.de', 'xn--ngstr-lra8j.com',
  'googlesource.com', 'chromium.org', 'chrome.com', 'golang.org',
  'pkg.dev', 'tensorflow.org', 'bazel.build', 'run.app',
  'g.dev', 'domains.google', 'research.google', 'about.google',
  'recaptcha.net', 'redirector.gvt1.com', 'gvt2.com', 'doubleclick.net',
  'googletagmanager.com', 'google-analytics.com', 'googlesyndication.com', 'googleadservices.com',
];
