/*
 * offline.js
 * Saves the site's static files so the toolkit also opens without internet.
 * Nothing typed or pasted into the page is read or stored here.
 */
'use strict';

(function () {
  if (!('serviceWorker' in navigator)) return;
  if (location.protocol !== 'https:' && location.protocol !== 'http:') return;

  // The published site lives under /calm-in-chaos/. A local copy opened at
  // another address still works online, but cannot register that scope.
  if (location.pathname.indexOf('/calm-in-chaos/') !== 0) return;

  window.addEventListener('load', function () {
    navigator.serviceWorker.register('/calm-in-chaos/sw.js', {
      scope: '/calm-in-chaos/',
      updateViaCache: 'none'
    }).catch(function () {
      // If the browser cannot save the site, it keeps working online.
    });
  });
})();
