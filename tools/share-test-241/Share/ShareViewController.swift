// SPDX-License-Identifier: GPL-2.0-or-later
#if WORD_LAB
import WordCard
#else
import HengeTextKit
#endif
import SwiftUI
import UIKit
import UniformTypeIdentifiers

final class ShareViewController: UIViewController {
    private var host: UIHostingController<SharePanel>?

    override func viewDidLoad() {
        super.viewDidLoad()
        preferredContentSize = CGSize(width: 420, height: 430)
        let panel = UIHostingController(rootView: panel(nil, loading: true))
        host = panel
        addChild(panel)
        panel.view.frame = view.bounds
        panel.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(panel.view)
        panel.didMove(toParent: self)
        readInput()
    }

    private func panel(_ text: String?, loading: Bool) -> SharePanel {
        SharePanel(text: text, loading: loading) { [weak self] in
            self?.extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
        }
    }

    private func readInput() {
        let items = extensionContext?.inputItems as? [NSExtensionItem] ?? []
        let providers = items.flatMap { $0.attachments ?? [] }
        let fallback = items.compactMap { $0.attributedContentText?.string }.first
        for type in [UTType.plainText, .text, .url] {
            guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(type.identifier) })
                else { continue }
            provider.loadItem(forTypeIdentifier: type.identifier, options: nil) { [weak self] value, _ in
                let text: String?
                switch value {
                case let s as String: text = s
                case let a as NSAttributedString: text = a.string
                case let url as URL where ["https", "http"].contains(url.scheme?.lowercased() ?? ""):
                    text = url.absoluteString
                case let data as Data: text = String(data: data.prefix(65536), encoding: .utf8)
                default: text = nil
                }
                DispatchQueue.main.async { self?.finish(text ?? fallback) }
            }
            return
        }
        finish(fallback)
    }

    private func finish(_ text: String?) {
        host?.rootView = panel(text, loading: false)
    }
}

private struct SharePanel: View {
    let text: String?
    let loading: Bool
    let done: () -> Void

    var body: some View {
        VStack(spacing: 12) {
            HStack {
                #if WORD_LAB
                Text("Word Lens").font(.title2.bold())
                #elseif SHARE_V2
                Text("Henge Text · V2").font(.title2.bold())
                #else
                Text("Henge Text").font(.title2.bold())
                #endif
                Spacer()
                Button("Done", action: done).font(.headline)
            }
            ScrollView {
                if loading {
                    ProgressView("Reading shared text…")
                } else if let text, !text.isEmpty {
                    Readout(text)
                } else {
                    Text("No text received. Select plain text in Notes and share the selection.")
                }
            }
            Text("Processed on this device. Nothing is saved.").font(.caption).foregroundStyle(.secondary)
        }
        .padding(22)
    }
}
