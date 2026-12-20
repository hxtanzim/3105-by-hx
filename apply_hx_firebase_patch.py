

#!/usr/bin/env python3

from pathlib import Path
import re

# -------------------------------------------------
# HX CHEATS CONFIGURATION
# -------------------------------------------------

APP_FILE = Path("ThreeOneOSFive/App.swift")

FIREBASE_API_KEY = "AIzaSyC3WnQPnYhNa8bNDFwnKj_54ovE93F32Hs"
DATABASE_URL = "https://ern-all-default-rtdb.firebaseio.com"

APP_EXPIRY = "2026-12-31T23:59:59+06:00"

# -------------------------------------------------
# FIREBASE AUTHENTICATION GATE
# -------------------------------------------------

SWIFT_CODE = r'''

// MARK: - HX CHEATS Firebase Authentication

import Foundation
import SwiftUI
import UIKit

private struct HXFirebaseAuthGate: ViewModifier {

    @State private var username = ""
    @State private var password = ""
    @State private var message = ""
    @State private var busy = false
    @State private var authenticated = false

    private let apiKey = "''' + FIREBASE_API_KEY + r'''"
    private let databaseURL = "''' + DATABASE_URL + r'''"
    private let appExpiry = "''' + APP_EXPIRY + r'''"

    func body(content: Content) -> some View {
        ZStack {
            content
                .disabled(!authenticated)
                .blur(radius: authenticated ? 0 : 3)

            if !authenticated {
                loginView
                    .transition(.opacity)
                    .zIndex(1000)
            }
        }
        .task {
            if !isAppValid() {
                message = "HX CHEATS — APP EXPIRED"
            }
        }
    }

    private var loginView: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            VStack(spacing: 18) {
                Spacer()

                Text("HX CHEATS")
                    .font(.system(size: 34, weight: .black, design: .rounded))
                    .foregroundColor(.white)

                Text("MEMBER LOGIN")
                    .font(.system(size: 12, weight: .bold))
                    .tracking(4)
                    .foregroundColor(.red)

                VStack(spacing: 12) {
                    TextField("Username or email", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.emailAddress)
                        .padding(15)
                        .background(Color.white.opacity(0.1))
                        .foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 12))

                    SecureField("Password", text: $password)
                        .padding(15)
                        .background(Color.white.opacity(0.1))
                        .foregroundColor(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                }
                .padding(.horizontal, 28)

                Button(action: signIn) {
                    HStack {
                        if busy {
                            ProgressView().tint(.white)
                        }

                        Text(busy ? "CHECKING..." : "LOGIN")
                            .fontWeight(.bold)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(15)
                    .background(Color.red)
                    .foregroundColor(.white)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                }
                .disabled(
                    busy ||
                    username.trimmingCharacters(in: .whitespaces).isEmpty ||
                    password.isEmpty ||
                    !isAppValid()
                )
                .padding(.horizontal, 28)

                if !message.isEmpty {
                    Text(message)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundColor(.orange)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 28)
                }

                Text("AUTHORIZED USERS ONLY")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundColor(.gray)
                    .tracking(2)

                Spacer()
            }
            .padding(.vertical, 35)
        }
    }

    private func isAppValid() -> Bool {
        let formatter = ISO8601DateFormatter()

        guard let expiry = formatter.date(from: appExpiry) else {
            return false
        }

        return Date() <= expiry
    }

    private func signIn() {
        guard isAppValid() else {
            message = "HX CHEATS — APP EXPIRED"
            return
        }

        guard !busy else { return }

        busy = true
        message = ""

        let raw = username
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()

        let email = raw.contains("@")
            ? raw
            : "\(raw)@hxcheats.app"

        Task {
            do {
                let token = try await firebaseSignIn(
                    email: email,
                    password: password
                )

                try await validateAccount(
                    uid: token.uid,
                    idToken: token.idToken
                )

                await MainActor.run {
                    authenticated = true
                    busy = false
                    password = ""
                    message = ""
                }

            } catch {
                await MainActor.run {
                    busy = false
                    message = error.localizedDescription
                }
            }
        }
    }

    // Firebase sign-in response:
    // localId is Firebase's actual user UID.

    private struct FirebaseToken: Decodable {
        let idToken: String
        let localId: String

        var uid: String {
            localId
        }
    }

    private func firebaseSignIn(
        email: String,
        password: String
    ) async throws -> FirebaseToken {

        let endpoint =
            "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=\(apiKey)"

        guard let url = URL(string: endpoint) else {
            throw HXError("Invalid Firebase authentication URL.")
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue(
            "application/json",
            forHTTPHeaderField: "Content-Type"
        )

        request.httpBody = try JSONSerialization.data(
            withJSONObject: [
                "email": email,
                "password": password,
                "returnSecureToken": true
            ]
        )

        let (data, response) = try await URLSession.shared.data(
            for: request
        )

        guard let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode) else {

            let errorText = firebaseError(data)
            throw HXError(errorText)
        }

        return try JSONDecoder().decode(
            FirebaseToken.self,
            from: data
        )
    }

    private func validateAccount(
        uid: String,
        idToken: String
    ) async throws {

        let path =
            "\(databaseURL)/hx_cheats_accounts/\(uid).json"

        guard var components = URLComponents(string: path) else {
            throw HXError("Invalid account database URL.")
        }

        components.queryItems = [
            URLQueryItem(name: "auth", value: idToken)
        ]

        guard let url = components.url else {
            throw HXError("Invalid account URL.")
        }

        let (data, response) = try await URLSession.shared.data(
            from: url
        )

        guard let http = response as? HTTPURLResponse,
              (200..<300).contains(http.statusCode) else {
            throw HXError("Could not verify your account.")
        }

        guard let record = try JSONSerialization.jsonObject(
            with: data
        ) as? [String: Any] else {
            throw HXError(
                "Account is not configured by the administrator."
            )
        }

        guard let active = record["active"] as? Bool,
              active else {
            throw HXError(
                "This account is suspended or not activated."
            )
        }

        guard let expiryText = record["expiresAt"] as? String,
              let expiry = ISO8601DateFormatter().date(
                from: expiryText
              ) else {
            throw HXError("Account expiry date is invalid.")
        }

        guard Date() <= expiry else {
            throw HXError("Your account has expired.")
        }

        let deviceID =
            UIDevice.current.identifierForVendor?.uuidString
            ?? "unknown-device"

        if let boundID = record["deviceId"] as? String,
           !boundID.isEmpty {

            guard boundID == deviceID else {
                throw HXError(
                    "This account is already bound to another device."
                )
            }

        } else {

            var patchURL = URLComponents(
                string: "\(databaseURL)/hx_cheats_accounts/\(uid).json"
            )

            patchURL?.queryItems = [
                URLQueryItem(name: "auth", value: idToken)
            ]

            guard let finalURL = patchURL?.url else {
                throw HXError("Invalid device binding URL.")
            }

            var request = URLRequest(url: finalURL)
            request.httpMethod = "PATCH"
            request.setValue(
                "application/json",
                forHTTPHeaderField: "Content-Type"
            )

            request.httpBody = try JSONSerialization.data(
                withJSONObject: ["deviceId": deviceID]
            )

            let (_, patchResponse) =
                try await URLSession.shared.data(for: request)

            guard let patchHTTP =
                    patchResponse as? HTTPURLResponse,
                  (200..<300).contains(patchHTTP.statusCode) else {
                throw HXError("Could not bind this account to the device.")
            }
        }
    }

    private func firebaseError(_ data: Data) -> String {
        guard let object = try? JSONSerialization.jsonObject(
            with: data
        ) as? [String: Any],
        let error = object["error"] as? [String: Any],
        let code = error["message"] as? String else {
            return "Login failed. Check your internet connection."
        }

        switch code {
        case "EMAIL_NOT_FOUND",
             "INVALID_PASSWORD",
             "INVALID_LOGIN_CREDENTIALS":
            return "Incorrect username/email or password."

        case "USER_DISABLED":
            return "This account has been disabled."

        case "TOO_MANY_ATTEMPTS_TRY_LATER":
            return "Too many attempts. Try again later."

        default:
            return code.replacingOccurrences(
                of: "_",
                with: " "
            )
        }
    }

    private struct HXError: LocalizedError {
        let text: String

        init(_ text: String) {
            self.text = text
        }

        var errorDescription: String? {
            text
        }
    }
}

'''

# -------------------------------------------------
# PATCH APP.SWIFT
# -------------------------------------------------

if not APP_FILE.exists():
    raise SystemExit(
        "ERROR: ThreeOneOSFive/App.swift was not found. "
        "Run this script from the extracted project root."
    )

source = APP_FILE.read_text(encoding="utf-8")

if "HXFirebaseAuthGate" in source:
    print("HX Firebase gate already exists. No changes made.")
    raise SystemExit(0)

pattern = (
    r'(?m)^([ \t]*)\.onOpenURL\s*\{\s*url\s+in\s*\n'
    r'[ \t]*patchDraftCoordinator\.presentImport\(url\)\s*\n'
    r'[ \t]*\}'
)

match = re.search(pattern, source)

if not match:
    raise SystemExit(
        "ERROR: Could not locate the URL handler in App.swift. "
        "No files changed."
    )

indent = match.group(1)

replacement = (
    match.group(0)
    + "\n"
    + indent
    + ".modifier(HXFirebaseAuthGate())"
)

patched_source = re.sub(
    pattern,
    lambda _: replacement,
    source,
    count=1
)

APP_FILE.write_text(
    patched_source + "\n" + SWIFT_CODE,
    encoding="utf-8"
)

print("SUCCESS: HX CHEATS Firebase authentication added.")
print("Patched:", APP_FILE)

