/**
 * USHAR AI — Firebase Cloud Messaging Background Service Worker
 * Receives 48-hour retroactive phishing alerts and Family Guardian notifications.
 *
 * Public Firebase configuration is supplied dynamically via registration query params,
 * postMessage, or /api/firebase-config (zero hardcoded credentials).
 */

importScripts(
  "https://www.gstatic.com/firebasejs/13.4.0/firebase-app-compat.js",
);
importScripts(
  "https://www.gstatic.com/firebasejs/13.4.0/firebase-messaging-compat.js",
);

let messagingInitialized = false;

function readConfigFromLocation() {
  try {
    const params = new URL(self.location.href).searchParams;
    const apiKey = params.get("apiKey");
    const authDomain = params.get("authDomain");
    const projectId = params.get("projectId");
    const storageBucket = params.get("storageBucket");
    const messagingSenderId = params.get("messagingSenderId");
    const appId = params.get("appId");
    const measurementId = params.get("measurementId");

    if (!apiKey || !projectId || !messagingSenderId || !appId) {
      return null;
    }

    return {
      apiKey,
      authDomain: authDomain || undefined,
      projectId,
      storageBucket: storageBucket || undefined,
      messagingSenderId,
      appId,
      measurementId: measurementId || undefined,
    };
  } catch {
    return null;
  }
}

function initializeFirebaseMessaging(config) {
  if (messagingInitialized || !config || !config.apiKey || !config.appId) {
    return;
  }

  try {
    if (!firebase.apps || firebase.apps.length === 0) {
      firebase.initializeApp(config);
    }

    const messaging = firebase.messaging();
    messaging.onBackgroundMessage((payload) => {
      const notification = payload.notification || {};
      const data = payload.data || {};
      const title =
        notification.title || data.title || "USHAR AI — Security Alert";
      const body =
        notification.body ||
        data.body ||
        "A monitored URL or critical threat requires immediate attention.";

      const options = {
        body,
        icon: "/icon-192.png",
        badge: "/favicon-32x32.png",
        tag: data.tag || "ushar-security-alert",
        requireInteraction: data.severity === "CRITICAL",
        data: {
          url: data.url || "/",
          scanId: data.scanId || null,
          riskLevel: data.riskLevel || null,
        },
      };

      return self.registration.showNotification(title, options);
    });

    messagingInitialized = true;
  } catch (err) {
    console.error("[USHAR SW] Failed to initialize Firebase Messaging:", err);
  }
}

async function ensureInitializedFromEndpoint() {
  if (messagingInitialized) {
    return;
  }
  try {
    const res = await fetch("/api/firebase-config", { cache: "no-store" });
    if (!res.ok) {
      return;
    }
    const config = await res.json();
    initializeFirebaseMessaging(config);
  } catch {
    // Non-fatal: worker may still receive config via postMessage
  }
}

// Attempt synchronous initialization when registered with URL query parameters
const initialConfig = readConfigFromLocation();
if (initialConfig) {
  initializeFirebaseMessaging(initialConfig);
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    Promise.resolve()
      .then(() => ensureInitializedFromEndpoint())
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    Promise.resolve()
      .then(() => ensureInitializedFromEndpoint())
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "USHAR_FIREBASE_CONFIG") {
    initializeFirebaseMessaging(event.data.config);
  }
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl =
    (event.notification.data && event.notification.data.url) || "/";

  event.waitUntil(
    self.clients
      .matchAll({ type: "window", includeUncontrolled: true })
      .then((clientList) => {
        for (const client of clientList) {
          if ("focus" in client) {
            return client.focus();
          }
        }
        if (self.clients.openWindow) {
          return self.clients.openWindow(targetUrl);
        }
        return undefined;
      }),
  );
});
