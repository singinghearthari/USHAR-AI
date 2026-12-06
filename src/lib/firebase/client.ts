"use client";

import {
  getApp,
  getApps,
  initializeApp,
  type FirebaseApp,
  type FirebaseOptions,
} from "firebase/app";
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInAnonymously,
  signInWithPopup,
  signOut,
  type Auth,
  type Unsubscribe,
  type User,
  type UserCredential,
} from "firebase/auth";
import {
  getMessaging,
  getToken,
  isSupported,
  onMessage,
  type MessagePayload,
  type Messaging,
} from "firebase/messaging";
import { getFirebasePublicConfig } from "@/lib/env";

export type FcmRegistrationStatus =
  | "granted"
  | "denied"
  | "default"
  | "unsupported";

export interface FcmRegistrationResult {
  status: FcmRegistrationStatus;
  token: string | null;
  error?: string;
}

function assertBrowserContext(caller: string): void {
  if (typeof window === "undefined") {
    throw new Error(
      `${caller} must only be executed in a browser environment.`,
    );
  }
}

function getFirebaseOptions(): FirebaseOptions {
  const cfg = getFirebasePublicConfig();
  return {
    apiKey: cfg.apiKey,
    authDomain: cfg.authDomain,
    projectId: cfg.projectId,
    storageBucket: cfg.storageBucket,
    messagingSenderId: cfg.messagingSenderId,
    appId: cfg.appId,
    measurementId: cfg.measurementId,
  };
}

/**
 * Returns the singleton Firebase App instance configured via validated NEXT_PUBLIC_FIREBASE_* keys.
 */
export function getFirebaseApp(): FirebaseApp {
  assertBrowserContext("getFirebaseApp");
  if (getApps().length > 0) {
    return getApp();
  }
  return initializeApp(getFirebaseOptions());
}

/**
 * Returns the singleton Firebase Auth instance.
 */
export function getFirebaseAuth(): Auth {
  return getAuth(getFirebaseApp());
}

/**
 * Signs in with Google OAuth popup (with account picker prompt).
 */
export async function signInWithGoogle(): Promise<UserCredential> {
  const auth = getFirebaseAuth();
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: "select_account" });
  return signInWithPopup(auth, provider);
}

/**
 * Signs in anonymously for zero-friction Judge Demo Mode.
 */
export async function signInAsDemoGuest(): Promise<UserCredential> {
  const auth = getFirebaseAuth();
  return signInAnonymously(auth);
}

/**
 * Ensures there is an active Firebase user session; falls back to anonymous guest demo auth.
 */
export async function ensureDemoOrSignedInUser(): Promise<User> {
  const auth = getFirebaseAuth();
  await auth.authStateReady();
  if (auth.currentUser) {
    return auth.currentUser;
  }
  const credential = await signInAnonymously(auth);
  return credential.user;
}

/**
 * Signs out the active Firebase user (Google or Demo Guest).
 */
export async function signOutFirebaseUser(): Promise<void> {
  const auth = getFirebaseAuth();
  await signOut(auth);
}

/**
 * Subscribes to Firebase Auth state changes.
 */
export function subscribeToAuthState(
  listener: (user: User | null) => void,
): Unsubscribe {
  const auth = getFirebaseAuth();
  return onAuthStateChanged(auth, listener);
}

/**
 * Returns the current user's Firebase ID token, or null when unauthenticated.
 */
export async function getFirebaseIdToken(
  forceRefresh = false,
): Promise<string | null> {
  const auth = getFirebaseAuth();
  await auth.authStateReady();
  if (!auth.currentUser) {
    return null;
  }
  return auth.currentUser.getIdToken(forceRefresh);
}

/**
 * Checks whether the current browser supports Firebase Cloud Messaging Web Push.
 */
export async function isFcmSupported(): Promise<boolean> {
  if (
    typeof window === "undefined" ||
    !("serviceWorker" in navigator) ||
    !("Notification" in window)
  ) {
    return false;
  }
  try {
    return await isSupported();
  } catch {
    return false;
  }
}

/**
 * Registers the Firebase Messaging Service Worker passing public config parameters
 * so zero secrets or config values are hardcoded in public/firebase-messaging-sw.js.
 */
export async function registerFcmServiceWorker(): Promise<ServiceWorkerRegistration> {
  assertBrowserContext("registerFcmServiceWorker");
  if (!("serviceWorker" in navigator)) {
    throw new Error("Service Workers are not supported in this browser.");
  }

  const cfg = getFirebasePublicConfig();
  const swUrl = new URL("/firebase-messaging-sw.js", window.location.origin);
  swUrl.searchParams.set("apiKey", cfg.apiKey);
  swUrl.searchParams.set("authDomain", cfg.authDomain);
  swUrl.searchParams.set("projectId", cfg.projectId);
  swUrl.searchParams.set("storageBucket", cfg.storageBucket);
  swUrl.searchParams.set("messagingSenderId", cfg.messagingSenderId);
  swUrl.searchParams.set("appId", cfg.appId);
  swUrl.searchParams.set("measurementId", cfg.measurementId);

  const registration = await navigator.serviceWorker.register(swUrl.toString(), {
    scope: "/",
  });
  await navigator.serviceWorker.ready;

  const workerTarget =
    registration.active ?? registration.waiting ?? registration.installing;
  if (workerTarget) {
    workerTarget.postMessage({
      type: "USHAR_FIREBASE_CONFIG",
      config: {
        apiKey: cfg.apiKey,
        authDomain: cfg.authDomain,
        projectId: cfg.projectId,
        storageBucket: cfg.storageBucket,
        messagingSenderId: cfg.messagingSenderId,
        appId: cfg.appId,
        measurementId: cfg.measurementId,
      },
    });
  }

  return registration;
}

async function getFirebaseMessagingInstance(): Promise<Messaging | null> {
  const supported = await isFcmSupported();
  if (!supported) {
    return null;
  }
  return getMessaging(getFirebaseApp());
}

/**
 * Requests browser Notification permission, registers /firebase-messaging-sw.js,
 * and returns a Web Push FCM registration token using NEXT_PUBLIC_FIREBASE_VAPID_KEY.
 */
export async function registerFcmPushToken(): Promise<FcmRegistrationResult> {
  if (typeof window === "undefined") {
    return { status: "unsupported", token: null };
  }

  const supported = await isFcmSupported();
  if (!supported) {
    return {
      status: "unsupported",
      token: null,
      error: "Firebase Cloud Messaging is not supported in this browser.",
    };
  }

  const permission = await Notification.requestPermission();
  if (permission !== "granted") {
    return {
      status: permission,
      token: null,
      error:
        permission === "denied"
          ? "Notification permission was denied by the user."
          : "Notification permission prompt was dismissed.",
    };
  }

  try {
    const cfg = getFirebasePublicConfig();
    const [registration, messaging] = await Promise.all([
      registerFcmServiceWorker(),
      getFirebaseMessagingInstance(),
    ]);

    if (!messaging) {
      return {
        status: "unsupported",
        token: null,
        error: "Unable to initialize Firebase Messaging instance.",
      };
    }

    const token = await getToken(messaging, {
      vapidKey: cfg.vapidKey,
      serviceWorkerRegistration: registration,
    });

    if (!token) {
      return {
        status: "granted",
        token: null,
        error: "No FCM registration token was returned.",
      };
    }

    return { status: "granted", token };
  } catch (err) {
    return {
      status: "granted",
      token: null,
      error:
        err instanceof Error
          ? err.message
          : "Unknown error registering FCM token.",
    };
  }
}

/**
 * Subscribes to foreground FCM push messages when the USHAR AI tab is active.
 */
export async function subscribeToForegroundAlerts(
  handler: (payload: MessagePayload) => void,
): Promise<(() => void) | null> {
  const messaging = await getFirebaseMessagingInstance();
  if (!messaging) {
    return null;
  }
  return onMessage(messaging, handler);
}
