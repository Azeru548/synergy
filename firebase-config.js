// firebase-config.js
import { initializeApp, deleteApp } from "https://www.gstatic.com/firebasejs/11.0.0/firebase-app.js";
import { getAuth, signOut } from "https://www.gstatic.com/firebasejs/11.0.0/firebase-auth.js";
import { getFirestore } from "https://www.gstatic.com/firebasejs/11.0.0/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyB9ioiaiNAiGJi5ShegFiUBxVyu_4dkswg",
  authDomain: "synergy-e40e9.firebaseapp.com",
  projectId: "synergy-e40e9",
  storageBucket: "synergy-e40e9.firebasestorage.app",
  messagingSenderId: "944126214974",
  appId: "1:944126214974:web:02e6bc0da5d90dd397626f",
  measurementId: "G-J2FLMG2WSP"
};

const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app);

// Secondary app used ONLY to create new Auth users (register.html).
// createUserWithEmailAndPassword signs in as the new user on whichever
// Auth instance it is called on — calling it on the main `auth` would
// silently replace the signed-in admin's session. A separate named app
// has its own auth state, so the admin stays signed in throughout.
// Create it lazily and dispose of it after use (see register.html).
let secondaryApp = null;
let secondaryAuth = null;

export function getSecondaryAuth() {
  if (!secondaryAuth) {
    secondaryApp = initializeApp(firebaseConfig, 'secondary-auth');
    secondaryAuth = getAuth(secondaryApp);
  }
  return secondaryAuth;
}

export async function disposeSecondaryAuth() {
  if (!secondaryApp) return;
  const appToDelete = secondaryApp;
  const authToSignOut = secondaryAuth;
  secondaryApp = null;
  secondaryAuth = null;
  // Sign out and delete independently so a failure in one cannot skip the other.
  try {
    await signOut(authToSignOut);
  } catch (err) {
    console.warn('Failed to sign out secondary auth:', err);
  }
  try {
    await deleteApp(appToDelete);
  } catch (err) {
    console.warn('Failed to delete secondary auth app:', err);
  }
}

// PINs are stored as SHA-256 hashes, never as plain text.
export async function hashPin(pin) {
  const bytes = new TextEncoder().encode(String(pin));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// Compare an entered PIN with the stored value. Stored values are hashes.
// Old plain-text values still work so existing records do not break.
export async function pinMatches(stored, input) {
  if (!stored) return true; // no PIN set yet
  const value = String(stored);
  if (/^[0-9a-f]{64}$/.test(value)) {
    return (await hashPin(input)) === value;
  }
  return value === String(input);
}
