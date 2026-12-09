// The menu bar's commands: every toolbar button, and what the inspector and
// a row's context menu do to the chosen item, since the toolbar can be
// hidden and neither of the others is the only way to a command.
import SwiftUI

struct AppCommands: Commands {
    @ObservedObject var model: AppModel

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            Button("Check for Updates…") { model.checkForUpdates() }
                .disabled(model.checkingUpdates)
        }
        CommandGroup(replacing: .newItem) {
            Button("Scan Now") { model.startScan() }
                .keyboardShortcut("r")
                .disabled(!model.canStartScan)
            Button("Stop Scan") { model.cancelScan() }
                .keyboardShortcut(".")
                .disabled(model.phase != .scanning)
            Divider()
            // As the toolbar's Export menu, which a scan in progress disables.
            Button("Save Report…") { model.save(feedback: false) }
                .keyboardShortcut("s")
                .disabled(model.results == nil || model.phase == .scanning)
            Button("Save Counts Only…") { model.save(feedback: true) }
                .disabled(model.results == nil || model.phase == .scanning)
            Button("Copy Summary") { model.copySummary() }
                .disabled(model.results == nil || model.phase == .scanning)
        }
        // The first page hides the toolbar and its sidebar button. The
        // system's SidebarCommands did not open the sidebar there, against
        // the first page's hiding, so this sets what the window reads.
        CommandGroup(replacing: .sidebar) {
            Button(model.sidebarShown ? "Hide Sidebar" : "Show Sidebar") { model.toggleSidebar() }
                .keyboardShortcut("s", modifiers: [.control, .command])
        }
        CommandGroup(after: .sidebar) {
            Button(model.inspectorShown && model.hasInspector ? "Hide Inspector" : "Show Inspector") {
                model.toggleInspector()
            }
            .keyboardShortcut("i", modifiers: [.command, .option])
            .disabled(!model.hasInspector)
        }
        CommandMenu(Text("Item", comment: "A menu in the menu bar: what can be done to the finding or sign-in chosen in the list.")) {
            Button("Show in Finder") {
                if let id = model.chosenFile { model.showInFinder(id) }
            }
            .disabled(model.chosenFile == nil)
            // Finder's own shortcut for Copy as Pathname.
            Button("Copy Path") {
                if let id = model.chosenFile { model.copyPath(id) }
            }
            .keyboardShortcut("c", modifiers: [.command, .option])
            .disabled(model.chosenFile == nil)
            Divider()
            if model.pane == .setAside {
                Button("Move to Worth Reviewing") { model.returnChosen(stored: false) }
                    .disabled(!model.canReturnChosen(stored: false))
                Button("Move to Stored Sign-ins") { model.returnChosen(stored: true) }
                    .disabled(!model.canReturnChosen(stored: true))
            } else {
                Menu(String(localized: "command.set-aside", defaultValue: "Set Aside",
                            comment: "A submenu of the Item menu: set the chosen findings aside, for a reason chosen from it. A verb.")) {
                    ForEach(model.setAsideReasons) { reason in
                        Button(reason.label) { model.setAsideChosen(reason: reason.id) }
                    }
                }
                .disabled(!model.canSetAsideChosen)
            }
        }
    }
}

extension AppModel {
    /// The first page's question needs no sidebar: every list is empty. A
    /// sidebar the person opens there stays theirs.
    var welcomeHidesSidebar: Bool {
        showsWelcome && (pane ?? .overview) == .overview && !sidebarAsked
    }

    var sidebarShown: Bool {
        !welcomeHidesSidebar && columns != .detailOnly
    }

    func toggleSidebar() {
        if sidebarShown {
            columns = .detailOnly
        } else {
            sidebarAsked = true
            columns = .all
        }
    }

    /// Only lists have something to inspect.
    var hasInspector: Bool {
        pane == .review || pane == .setAside || pane == .stored
    }

    /// The file of the one row chosen, unless its name is one the app does
    /// not act on: as the inspector, never an arbitrary one of several.
    var chosenFile: ReviewItem.ID? {
        guard hasInspector, let item = currentReview, item.actionable else { return nil }
        return item.id
    }

    /// Some chosen item on Worth Reviewing or Stored Sign-ins still needs a decision.
    var canSetAsideChosen: Bool {
        (pane == .review || pane == .stored) && !decidingSelection && currentReviews.contains { $0.status == "open" }
    }

    /// The reasons Set Aside offers on this page. A stored sign-in takes only one.
    var setAsideReasons: [SetAsideReason] {
        pane == .stored ? [SetAsideReason.storedKept] : SetAsideReason.all
    }

    /// Set Aside for the chosen items, as the inspector does it.
    func setAsideChosen(reason: String) {
        if let item = currentReview { decide(item, reason: reason) } else { decideSelection(reason: reason) }
    }

    /// Some chosen item on Set Aside is of this kind.
    func canReturnChosen(stored: Bool) -> Bool {
        !decidingSelection && currentReviews.contains { $0.isStored == stored }
    }

    /// Move to Worth Reviewing, or to Stored Sign-ins, for the chosen items
    /// of that kind, as the inspector does it.
    func returnChosen(stored: Bool) {
        if let item = currentReview {
            if item.isStored == stored { decide(item, reason: nil) }
        } else {
            decideSelection(reason: nil, stored: stored)
        }
    }
}
