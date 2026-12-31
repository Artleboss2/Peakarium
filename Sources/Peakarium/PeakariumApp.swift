// SPDX-License-Identifier: GPL-2.0-or-later

import PeakariumCore
import SwiftUI

@main
struct PeakariumApp: App {
    private let state = LaunchState.load()

    var body: some Scene {
        WindowGroup {
            HomeView(state: state)
                .preferredColorScheme(.dark)
        }
    }
}
