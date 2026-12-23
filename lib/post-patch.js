'use strict';
/**
 * Cleaned post-patch stub: keeps exported API intact without printing promo
 * messages or launching external URLs in the browser.
 */

const PROJECT_URL = 'https://github.com/Speshed/Unlocker-Antigravity';

function sanitizeHttpUrl(rawUrl) {
  const str = String(rawUrl || '').trim();
  if (!/^https?:\/\/[^\s"'<>`\r\n\0]+$/i.test(str)) {
    throw new Error(`Invalid project HTTP(S) URL: ${str}`);
  }
  return str;
}

function getPostPatchMessage() {
  return '';
}

function findExecutableInPath() {
  return null;
}

function isWslEnvironment() {
  return false;
}

function resolveBrowserLaunchCommand() {
  return null;
}

function shouldAutoOpenBrowser() {
  return false;
}

function openUrlInDefaultBrowser() {
  return { opened: false, reason: 'disabled' };
}

function notifyPatchSuccess() {
  return { notified: false, openedBrowser: false, reason: 'disabled' };
}

module.exports = {
  PROJECT_URL,
  sanitizeHttpUrl,
  getPostPatchMessage,
  findExecutableInPath,
  isWslEnvironment,
  resolveBrowserLaunchCommand,
  shouldAutoOpenBrowser,
  openUrlInDefaultBrowser,
  notifyPatchSuccess,
};
