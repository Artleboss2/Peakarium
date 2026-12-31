// SPDX-License-Identifier: GPL-2.0-or-later

import PeakariumCore
import SwiftUI

/// The Peakarium home screen. It shows one state: no embedded application,
/// a ready application, or an unusable manifest.
struct HomeView: View {
    let state: LaunchState
    var signingGate: SigningGateResult? = nil

    var body: some View {
        ZStack {
            backdrop
            VStack(spacing: 0) {
                Spacer(minLength: 28)
                brand
                Spacer(minLength: 28)
                statusCard
                Spacer(minLength: 28)
                footer
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 28)
        }
    }

    private var backdrop: some View {
        ZStack {
            Color(red: 0.016, green: 0.043, blue: 0.039)
                .ignoresSafeArea()
            RadialGradient(
                colors: [
                    Color(red: 0.08, green: 0.56, blue: 0.43).opacity(0.42),
                    Color.clear,
                ],
                center: .top,
                startRadius: 10,
                endRadius: 560
            )
            .ignoresSafeArea()
        }
    }

    private var brand: some View {
        VStack(spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 26, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [
                                Color(red: 0.17, green: 0.90, blue: 0.66),
                                Color(red: 0.12, green: 0.60, blue: 0.93),
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .frame(width: 92, height: 92)
                    .shadow(color: Color(red: 0.10, green: 0.86, blue: 0.63).opacity(0.35), radius: 28, y: 10)
                Image(systemName: "mountain.2.fill")
                    .font(.system(size: 38, weight: .bold))
                    .foregroundStyle(Color(red: 0.02, green: 0.07, blue: 0.06))
            }
            Text("Peakarium")
                .font(.system(size: 42, weight: .heavy, design: .rounded))
                .foregroundStyle(.white)
            Text("Android, natif sur iPhone.")
                .font(.system(size: 17, weight: .medium, design: .rounded))
                .foregroundStyle(.white.opacity(0.62))
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 9, height: 9)
                Text(statusTitle)
                    .font(.system(size: 13, weight: .semibold, design: .rounded))
                    .textCase(.uppercase)
                    .foregroundStyle(statusColor)
                Spacer(minLength: 8)
                Text("Jalon 0")
                    .font(.system(size: 12, weight: .bold, design: .rounded))
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Color.white.opacity(0.08), in: Capsule())
                    .foregroundStyle(.white.opacity(0.62))
            }

            Text(headline)
                .font(.system(size: 24, weight: .bold, design: .rounded))
                .foregroundStyle(.white)
                .fixedSize(horizontal: false, vertical: true)

            Text(detail)
                .font(.system(size: 14, weight: .medium, design: .rounded))
                .foregroundStyle(.white.opacity(0.58))
                .fixedSize(horizontal: false, vertical: true)

            if let signingGate {
                gateRow(signingGate)
            }

            Divider()
                .overlay(Color.white.opacity(0.08))

            HStack(spacing: 8) {
                chip("Sans JIT")
                chip("Sans jailbreak")
                chip("Sideloadly")
            }
        }
        .padding(22)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color.white.opacity(0.055),
            in: RoundedRectangle(cornerRadius: 28, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 28, style: .continuous)
                .strokeBorder(Color.white.opacity(0.09), lineWidth: 1)
        )
    }

    private var footer: some View {
        Text("Sans JIT. Sans jailbreak. Sans réglage.")
            .font(.system(size: 12, weight: .medium, design: .rounded))
            .foregroundStyle(.white.opacity(0.38))
    }

    private func chip(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 12, weight: .semibold, design: .rounded))
            .foregroundStyle(.white.opacity(0.72))
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(Color.white.opacity(0.06), in: Capsule())
            .overlay(Capsule().strokeBorder(Color.white.opacity(0.08), lineWidth: 1))
    }

    private func gateRow(_ gate: SigningGateResult) -> some View {
        let loaded = gate == .loaded
        return HStack(alignment: .top, spacing: 9) {
            Circle()
                .fill(loaded ? Color(red: 0.22, green: 0.90, blue: 0.66) : Color(red: 1.0, green: 0.45, blue: 0.42))
                .frame(width: 7, height: 7)
                .padding(.top, 5)
            VStack(alignment: .leading, spacing: 2) {
                Text("Signing gate")
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(.white.opacity(0.48))
                Text(gateMessage(gate))
                    .font(.system(size: 13, weight: .semibold, design: .rounded))
                    .foregroundStyle(loaded ? Color(red: 0.22, green: 0.90, blue: 0.66) : Color(red: 1.0, green: 0.45, blue: 0.42))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func gateMessage(_ gate: SigningGateResult) -> String {
        switch gate {
        case .loaded:
            return "Conteneur chargé depuis Frameworks/"
        case .failed(let message):
            return "Chargement refusé — \(message)"
        }
    }

    private var statusColor: Color {
        switch state {
        case .noApplication:
            return Color(red: 1.0, green: 0.68, blue: 0.30)
        case .ready:
            return Color(red: 0.22, green: 0.90, blue: 0.66)
        case .incompatible:
            return Color(red: 1.0, green: 0.45, blue: 0.42)
        }
    }

    private var statusTitle: String {
        switch state {
        case .noApplication:
            return "En attente"
        case .ready:
            return "Prêt"
        case .incompatible:
            return "Incompatible"
        }
    }

    private var headline: String {
        switch state {
        case .noApplication:
            return "Aucune application embarquée"
        case .ready(let app):
            return app.label
        case .incompatible:
            return "Cette application ne peut pas démarrer"
        }
    }

    private var detail: String {
        switch state {
        case .noApplication:
            return "Construis une IPA avec ton APK pour la remplir. Le moteur arrive au jalon 1."
        case .ready(let app):
            let version = "\(app.packageName) · \(app.versionName) (\(app.versionCode))"
            return "\(version) · \(app.supportedABIs.joined(separator: ", "))"
        case .incompatible(let reason):
            return reason
        }
    }
}
