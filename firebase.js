// AfriVault Firebase client setup
// Firebase web config is public client-side configuration.
// Never place service-account credentials or private keys in this file.

import { initializeApp } from "https://www.gstatic.com/firebasejs/13.5.0/firebase-app.js";
import { getAuth } from "https://www.gstatic.com/firebasejs/13.5.0/firebase-auth.js";
import { getFirestore } from "https://www.gstatic.com/firebasejs/13.5.0/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyDveoqV9YkUZy5scnJDC1lRxLJWH7PlgkU",
  authDomain: "afrivault-72761.firebaseapp.com",
  projectId: "afrivault-72761",
  storageBucket: "afrivault-72761.firebasestorage.app",
  messagingSenderId: "765718878697",
  appId: "1:765718878697:web:886c15ef01cdc1255f5378"
};

export const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app);
