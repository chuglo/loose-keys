// Settings: automatic scanning, its helper, notifications, places to check,
// the menu bar and update checks.
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        // What went wrong with an action taken here: what failed, then why.
        form
            .alert(Text(model.settingsFailure?.title ?? ""), isPresented: failureShown, presenting: model.settingsFailure) { _ in
                Button("OK") { model.settingsFailure = nil }
            } message: { failure in
                Text(failure.reason)
            }
            .onAppear {
                model.settingsOpen = true
                // Folders added while the list couldn't be read show up once it can be.
                Task { await model.refreshPlaces() }
            }
            .onDisappear { model.settingsOpen = false }
    }

    private var form: some View {
        Form {
            if let monitor = model.monitor {
                scanning(monitor)
            } else {
                Section {
                    Text("Automatic scanning isn't available.").foregroundStyle(.secondary)
                    if let reason = model.monitorUnread {
                        Label(reason, systemImage: "exclamationmark.triangle").foregroundStyle(.red)
                    }
                }
            }
            places
            skippedFolders
            if let monitor = model.monitor {
                menuBar(monitor)
                updates(monitor)
            }
        }
        .formStyle(.grouped)
        .frame(width: 520)
        .fixedSize(horizontal: false, vertical: true)
        .dropDestination(for: URL.self) { folders, _ in
            model.addFolders(folders, from: .settings)
            return !folders.isEmpty
        }
    }

    private var failureShown: Binding<Bool> {
        Binding(get: { model.settingsFailure != nil }, set: { if !$0 { model.settingsFailure = nil } })
    }

    /// The switch with its state beneath it. The rest shows only while the
    /// switch is on: the helper when it needs something done, check timing,
    /// Pause, and notifications, which only the helper sends.
    @ViewBuilder private func scanning(_ monitor: MonitorStatus) -> some View {
        Section {
            // As on the Overview: the line under the switch says what turning
            // it on does, so there is no question to answer as well.
            Toggle(isOn: Binding(
                get: { monitor.enabled },
                set: { model.setMonitoring(enabled: $0, paused: false, from: .settings) })) {
                Text("Scan Automatically")
                Text(monitor.enabled ? model.backgroundState.text
                     : String(localized: "Checks your files whenever they change, even when the app is closed.",
                              comment: "Under the Scan Automatically switch while it is off, and under Automatic Scanning in Overview: what turning it on does."))
            }
            .disabled(!model.canSwitchMonitoring(monitor))
            if monitor.enabled, let helper = helperProblem(monitor) {
                LabeledContent {
                    switch helper.fix {
                    case .restart:
                        Button("Restart Helper") { model.restartHelper() }
                            .disabled(model.restartingHelper)
                    case .approve:
                        Button("Open System Settings") { model.openLoginItems() }
                    }
                } label: {
                    Text("Helper")
                    Text(helper.text)
                }
            }
            if let error = model.monitorFailure ?? monitor.health.error {
                Label(EngineText.shown(error), systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            }
            if let notice = model.listFullNotice {
                Text(EngineText.shown(notice)).foregroundStyle(.secondary)
            }
            if monitor.enabled {
                BackgroundCheckDetails(health: monitor.health)
                // Neither switch can be used during a scan, so that a setting
                // is never changed under one that is running.
                Toggle("Pause Scanning", isOn: Binding(
                    get: { monitor.paused },
                    set: { model.setMonitoring(enabled: true, paused: $0, from: .settings) }))
                    .disabled(model.phase == .scanning)
                notifications(monitor)
            }
        }
    }

    /// The folders every scan includes. Added folders are kept until removed;
    /// the helper watches only the home folder.
    @ViewBuilder private var places: some View {
        Section {
            if let places = model.places {
                if let home = places.home {
                    LabeledContent {
                        Text("Always included").foregroundStyle(.secondary)
                    } label: {
                        Label(home, systemImage: "house")
                    }
                } else {
                    Label(OverviewView.cannotScan(places.homeError), systemImage: "exclamationmark.triangle")
                }
                ForEach(Array(places.extra.enumerated()), id: \.offset) { index, folder in
                    LabeledContent {
                        Button("Remove") { model.removeFolder(index, shown: folder, from: .settings) }
                    } label: {
                        Label(folder, systemImage: "folder")
                    }
                }
            }
            if model.placesProblem != nil {
                Text("Couldn't read the list of folders you added.")
            }
            Button("Add Folder or Drive…") { model.addFolder(from: .settings) }
        } header: {
            Text("Places to Check")
        } footer: {
            Text("Automatic scanning doesn't include added folders and drives. Use Scan Now to check them.")
        }
    }

    /// The folders left out with Stop Checking in the inspector, apart from the
    /// places to check. Shown only when there are some, or their list, kept in
    /// the review list, could not be read: then it says nothing of which.
    @ViewBuilder private var skippedFolders: some View {
        let skipped = model.reviewProblem == nil ? model.review?.skipped ?? [] : []
        if !skipped.isEmpty || model.reviewProblem != nil {
            Section {
                // Known by path, which the engine keeps unique.
                ForEach(Array(skipped.enumerated()), id: \.element) { index, folder in
                    LabeledContent {
                        Button("Include Again") { model.checkFolderAgain(index, shown: folder, from: .settings) }
                    } label: {
                        Label(folder, systemImage: "folder.badge.minus")
                    }
                }
                if model.reviewProblem != nil {
                    Text("Couldn't read the list of folders you skipped.")
                }
            } header: {
                Text("Skipped Folders", comment: "Settings, the heading over the folders scans leave out because the person chose Stop Checking.")
            } footer: {
                if !skipped.isEmpty {
                    Text(FolderScopeText.exceptions)
                }
            }
        }
    }

    /// What the button beside the helper's state does.
    private enum HelperFix { case restart, approve }

    /// What the helper needs, if it is not simply running. macOS reports a
    /// registered helper as enabled even when it will not start.
    private func helperProblem(_ monitor: MonitorStatus) -> (text: String, fix: HelperFix)? {
        // Just turned on, the helper is starting: not yet registered or running.
        if model.helperStarting, monitor.login == 1 || monitor.login == 2 { return nil }
        switch monitor.login {
        case 2:
            return monitor.health.running == false
                ? (String(localized: "Not running", comment: "Settings, beside Helper: the state of the helper (a singular noun). It is registered with macOS, but not running."), .restart)
                : nil
        case 3:
            return (LoginItemsText.approveHelper, .approve)
        case 4:
            return (String(localized: "macOS couldn't start it", comment: "Settings, beside Helper: macOS refused to start the helper (a singular noun)."), .restart)
        default:
            return (String(localized: "Not started", comment: "Settings, beside Helper: the state of the helper (a singular noun). It is not registered with macOS."), .restart)
        }
    }

    @ViewBuilder private func notifications(_ monitor: MonitorStatus) -> some View {
        let permission = model.review?.permission ?? "checking"
        LabeledContent {
            // Once macOS has an answer it no longer asks: the switch is in
            // System Settings, either way.
            if model.canAskForNotifications {
                Button("Set Up Notifications…") { model.enableNotifications(from: .settings) }
                    .disabled(model.awaitingPermission)
            } else if permission == "denied" || permission == "allowed" {
                Button("Open System Settings") { model.openNotificationSettings() }
            }
        } label: {
            Text("Notifications")
            Text(model.awaitingPermission
                 ? String(localized: "Waiting for your answer…", comment: "Settings, the state of notifications while macOS asks the person whether to allow them.")
                 : permissionText(permission))
        }
        if monitor.pendingDelivery {
            LabeledContent {
                if monitor.attempts >= 3 {
                    Button("Try Again") { model.retryNotifications() }
                }
            } label: {
                Text("Pending Notification")
                Text("Not sent yet. The finding is in Worth Reviewing.")
            }
        }
    }

    @ViewBuilder private func menuBar(_ monitor: MonitorStatus) -> some View {
        Section {
            // What was last saved, which the next status read only confirms.
            Toggle("Show in Menu Bar", isOn: Binding(
                get: { model.menuBarOn },
                set: { model.setMenuBar($0, from: .settings) }))
                .disabled(model.monitorFailure != nil)
            if monitor.enabled, monitor.menuBar {
                if monitor.appLogin == 3 {
                    LabeledContent {
                        Button("Open System Settings") { model.openLoginItems() }
                    } label: {
                        Text("Turn on Loose Keys in Login Items to show the icon at login.").foregroundStyle(.secondary)
                    }
                } else if monitor.appLogin != 2 {
                    Text("Shown only while the app is open, because Loose Keys isn't in Login Items.").foregroundStyle(.secondary)
                }
            }
        }
    }

    /// As the engine last said. Check for Updates… in the app menu checks once.
    @ViewBuilder private func updates(_ monitor: MonitorStatus) -> some View {
        Section {
            Toggle("Check for Updates Automatically", isOn: Binding(
                get: { monitor.updateCheck == true },
                set: { model.setUpdateCheck($0, from: .settings) }))
                .disabled(model.monitorFailure != nil)
        }
    }

    private func permissionText(_ permission: String) -> String {
        switch permission {
        case "allowed":
            return String(localized: "notifications.allowed", defaultValue: "Allowed",
                          comment: "Settings, the state of notifications (a plural noun): macOS allows them.")
        case "denied":
            return String(localized: "Off in System Settings",
                          comment: "Settings, the state of notifications (a plural noun): turned off for this app in System Settings.")
        case "unavailable outside an app bundle":
            return String(localized: "Only available when Loose Keys runs as an app",
                          comment: "Settings, the state of notifications: macOS allows them only to an app opened from its bundle.")
        case "request failed":
            return String(localized: "macOS couldn't show the request. Try again.",
                          comment: "The state of notifications: macOS could not ask the person whether to allow them.")
        case "checking":
            return String(localized: "Checking…", comment: "Settings, the state of notifications while the app asks macOS whether they are allowed.")
        default:
            return String(localized: "Not asked yet", comment: "Settings, the state of notifications (a plural noun): the person has not been asked whether to allow them.")
        }
    }
}

/// Diagnostic timing is separate from the status and coverage warnings.
struct BackgroundCheckDetails: View {
    let health: HelperHealth

    var body: some View {
        LabeledContent("Last Check", value: health.lastScan.map { localTime($0) }
                       ?? String(localized: "No checks yet", comment: "Check details, beside Last Check: the helper has recorded no check."))
        LabeledContent("Last Full Scan", value: health.fullPass.map { localTime($0) }
                       ?? String(localized: "Not completed yet", comment: "Check details, beside Last Full Scan: no full scan by the helper has finished."))
        if let left = health.left, left > 0 {
            Text(String(localized: "At least \(left) folders left to check in this full scan.",
                        comment: "Check details: how many folders the helper's current full scan has still to read, at the least."))
                .foregroundStyle(.secondary)
        }
    }
}
