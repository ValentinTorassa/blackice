import Foundation
import Testing
@testable import BlackiceCore

// The built-in table of macOS services, and the two ways around per-host rules: that table and
// [[allow]] rules with hosts = ["*"].

/// Code that runs commands or fetches URLs for someone else. None of it may be in the table.
/// Identifiers read with `codesign -dv` on macOS 27.0.1. ApplePeersTests reads it too.
let generalPurpose = [
    "com.apple.curl", "com.apple.nscurl", "com.apple.python3", "com.apple.perl", "com.apple.perl5", "com.apple.ruby",
    "com.apple.bash", "com.apple.zsh", "com.apple.sh", "com.apple.dash", "com.apple.ksh", "com.apple.csh",
    "com.apple.ssh", "com.apple.scp", "com.apple.sftp", "com.apple.ssh-keyscan", "com.apple.nc", "com.apple.git",
    "com.apple.osascript", "com.apple.jsc", "com.apple.swift-frontend", "com.apple.dt.xcode_select.tool-shim-public",
    "com.apple.rsync", "com.apple.openssl", "com.apple.tftp", "com.apple.smbutil", "com.apple.automatorCLI",
    "com.apple.shortcuts.ShortcutsCommandLine", "com.apple.WorkflowKit.BackgroundShortcutRunner",
    "com.apple.Terminal", "com.tcltk.tclsh",
    "com.apple.Safari", "com.apple.WebKit.Networking", "com.apple.WebKit.WebContent", "com.apple.nsurlsessiond",
    // Resolves names for every app; its own port-53 flows have a separate exemption.
    "com.apple.mDNSResponder",
]

/// Apple's own domains, its top-level domain `apple` among them. Only the certificate services
/// may list others, the three services below their relays, and cloudd its storage hosts.
private let appleDomains = ["apple.com", "icloud.com", "icloud-content.com", "apple-cloudkit.com", "cdn-apple.com",
                            "mzstatic.com", "aaplimg.com", "apple-dns.net", "ls4-apple.com.akadns.net", "apple"]
private let certificateServices: Set = ["com.apple.trustd", "com.apple.ocspd"]
/// The relays of Safe Browsing, Private Cloud Compute and Shazam's events daemon, on the domains of
/// the companies that run them: each service's own, as whole hosts, and nobody else's.
private let relays: [String: Set<String>] = [
    "com.apple.Safari.SafeBrowsing": ["ohttp-relay1.fastly-edge.com", "apple-relay.cloudflare.com"],
    "com.apple.privatecloudcomputed": ["apple-relay.fastly-edge.com", "apple-relay.cloudflare.com"],
    "com.apple.shazameventsd": ["apple-relay.cloudflare.com"],
]
/// Where cloudd was seen fetching the contents of iCloud files outside Apple's domains: whole
/// hosts, and cloudd's alone.
private let storage: [String: Set<String>] = [
    "com.apple.cloudd": ["gcs-us-00003.content-storage-download.googleapis.com",
                         "us-std-00001.s3.dualstack.us-east-1.amazonaws.com"],
]

struct AppleServicesTableTests {
    @Test func entriesAreWellFormed() {
        let ids = AppleServices.entries.map(\.signingID)
        #expect(Set(ids).count == ids.count, "duplicate signing identifiers")
        #expect(ids == ids.sorted())
        #expect(AppleServices.table.count == ids.count)
        for (id, hosts) in AppleServices.entries {
            #expect(validSigningID(id) && id.hasPrefix("com.apple."), "\(id)")
            #expect(!hosts.isEmpty, "\(id)")
            // Every pattern compiles, and none is listed twice.
            let patterns = AppleServices.table[id] ?? []
            #expect(patterns.count == hosts.count, "\(id) has a pattern that is not a host or *.domain")
            #expect(Set(patterns.map(\.source)).count == hosts.count, "\(id) lists a pattern twice")
        }
        #expect(Set(AppleServices.certificateHosts).count == AppleServices.certificateHosts.count)
    }

    @Test func generalPurposeToolsAreNeverCovered() {
        for id in generalPurpose {
            #expect(AppleServices.table[id] == nil, "\(id) is in the table")
            #expect(!AppleServices.covers(SigningIdentity(signingID: id, teamID: nil)), "\(id)")
        }
        let ids = AppleServices.entries.map(\.signingID)
        #expect(!ids.contains { $0.lowercased().contains("curl") })
        // No WebKit process; of Safari, only its Safe Browsing service, to its own hosts.
        #expect(!ids.contains { $0.lowercased().hasPrefix("com.apple.webkit") })
        #expect(ids.filter { $0.lowercased().hasPrefix("com.apple.safari") } == ["com.apple.Safari.SafeBrowsing"])
        #expect(AppleServices.table["com.apple.Safari.SafeBrowsing"]?.contains { $0.wildcard } == false)
    }

    /// dataaccessd and the contacts sync also sync accounts of other providers, and accountsd signs
    /// in to them: those need a rule. The first two get iCloud only and accountsd the iTunes Store
    /// only, where it was seen on 4 December 2026 (it was not in the table until then).
    @Test func otherProvidersAccountsNeedARule() {
        let others = ["calendar.google.com", "www.googleapis.com", "accounts.google.com", "outlook.office365.com",
                      "login.microsoftonline.com", "caldav.example.com"]
        for id in ["com.apple.dataaccess.dataaccessd", "com.apple.AddressBookSourceSync"] {
            let sync = SigningIdentity(signingID: id, teamID: nil)
            #expect(AppleServices.allows(sync, host: "p404-caldav.icloud.com"), "\(id)")
            for host in others { #expect(!AppleServices.allows(sync, host: host), "\(id) \(host)") }
        }
        let accountsd = SigningIdentity(signingID: "com.apple.accountsd", teamID: nil)
        #expect(AppleServices.table["com.apple.accountsd"]?.map(\.source) == ["*.itunes.apple.com"])
        // The hosts it was seen at, and the same store host of another account.
        for host in ["bag.itunes.apple.com", "p37-buy.itunes.apple.com", "p52-buy.itunes.apple.com"] {
            #expect(AppleServices.allows(accountsd, host: host), "\(host)")
        }
        // Nothing of another provider, and no other domain of Apple's either.
        for host in others + ["gateway.icloud.com", "gsa.apple.com", "itunes.apple.com.example.org"] {
            #expect(!AppleServices.allows(accountsd, host: host), "\(host)")
        }
        // Apple platform code only, and only under that identifier.
        #expect(!AppleServices.allows(SigningIdentity(signingID: "com.apple.accountsd", teamID: "ABCDE12345"),
                                      host: "bag.itunes.apple.com"))
        #expect(!AppleServices.covers(SigningIdentity(signingID: "com.apple.accountsd.accountsd", teamID: nil)))
    }

    @Test func hostsStayOnApplesDomainsExceptForCertificateChecksRelaysAndStorage() {
        var relaysListed: [String: Set<String>] = [:], storageListed: [String: Set<String>] = [:]
        for (id, patterns) in AppleServices.table {
            for pattern in patterns {
                let host = pattern.wildcard ? String(pattern.suffix.dropFirst()) : pattern.suffix
                let apple = appleDomains.contains { host == $0 || host.hasSuffix("." + $0) }
                if certificateServices.contains(id) {
                    #expect(apple || AppleServices.certificateHosts.contains(pattern.source), "\(id): \(pattern.source)")
                } else if !apple {
                    // A relay or a storage host: a whole host, one of that service's.
                    let relay = relays[id]?.contains(pattern.source) == true
                    #expect(!pattern.wildcard && (relay || storage[id]?.contains(pattern.source) == true),
                            "\(id) may reach \(pattern.source), outside Apple's domains")
                    if relay {
                        relaysListed[id, default: []].insert(pattern.source)
                    } else {
                        storageListed[id, default: []].insert(pattern.source)
                    }
                }
            }
        }
        #expect(relaysListed == relays)
        #expect(storageListed == storage)
    }

    /// cloudd fetches the contents of iCloud files from storage that other companies run. It gets
    /// the two hosts it was seen at on the Mac (5 November to 6 December 2026), whole, and one
    /// more host of Apple's CDN.
    @Test func clouddReachesTheStorageHostsItWasSeenAt() {
        let cloudd = SigningIdentity(signingID: "com.apple.cloudd", teamID: nil)
        for host in ["gcs-us-00003.content-storage-download.googleapis.com",
                     "us-std-00001.s3.dualstack.us-east-1.amazonaws.com", "publicassets.cdn-apple.com",
                     "gateway.icloud.com"] {
            #expect(AppleServices.allows(cloudd, host: host), "\(host)")
        }
        // No other storage there: another number or region, the upload host, the service's own
        // host, a name under the seen one, or anything else on those companies' domains.
        for host in ["gcs-us-00002.content-storage-download.googleapis.com", "gcs-eu-00003.content-storage-download.googleapis.com",
                     "gcs-us-00003.content-storage-upload.googleapis.com", "content-storage-download.googleapis.com",
                     "storage.googleapis.com", "www.googleapis.com",
                     "us-std-00002.s3.dualstack.us-east-1.amazonaws.com", "us-std-00001.s3.dualstack.eu-west-1.amazonaws.com",
                     "us-std-00001.s3.amazonaws.com", "s3.dualstack.us-east-1.amazonaws.com",
                     "someone.s3.dualstack.us-east-1.amazonaws.com", "x.us-std-00001.s3.dualstack.us-east-1.amazonaws.com",
                     "us-std-00001.s3.dualstack.us-east-1.amazonaws.com.example.org", "images.cdn-apple.com"] {
            #expect(!AppleServices.allows(cloudd, host: host), "\(host)")
        }
        // cloudd's alone, and Apple platform code only.
        for id in ["com.apple.bird", "com.apple.akd", "com.apple.cloudphotod", "com.apple.accountsd", "com.apple.shazameventsd"] {
            let other = SigningIdentity(signingID: id, teamID: nil)
            for host in storage["com.apple.cloudd"] ?? [] { #expect(!AppleServices.allows(other, host: host), "\(id) \(host)") }
        }
        #expect(!AppleServices.allows(SigningIdentity(signingID: "com.apple.cloudd", teamID: "ABCDE12345"),
                                      host: "us-std-00001.s3.dualstack.us-east-1.amazonaws.com"))
    }

    @Test func onlyApplePlatformCodeMatches() {
        let cloudd = SigningIdentity(signingID: "com.apple.cloudd", teamID: nil)
        #expect(AppleServices.covers(cloudd))
        #expect(AppleServices.allows(cloudd, host: "gateway.icloud.com"))
        #expect(AppleServices.allows(cloudd, host: "p01-ckdatabase.icloud.com"))
        #expect(!AppleServices.allows(cloudd, host: "icloud.com"))
        #expect(!AppleServices.allows(cloudd, host: "example.org"))
        #expect(!AppleServices.allows(cloudd, host: "gateway.icloud.com.example.org"))
        // The same identifier with a Team ID is someone else's code, and so are Apple's
        // Command Line Tools, which carry Apple's Team ID rather than none.
        for team in ["ABCDE12345", "59GAB85EFG"] {
            let other = SigningIdentity(signingID: "com.apple.cloudd", teamID: team)
            #expect(!AppleServices.covers(other) && !AppleServices.allows(other, host: "gateway.icloud.com"))
        }
        let trustd = SigningIdentity(signingID: "com.apple.trustd", teamID: nil)
        for host in ["ocsp.apple.com", "valid.apple.com", "ocsp.digicert.com", "crl3.digicert.com", "r10.c.lencr.org",
                     "o.pki.goog", "pki.goog", "ocsp.sectigo.com"] {
            #expect(AppleServices.allows(trustd, host: host), "\(host)")
        }
        #expect(!AppleServices.allows(trustd, host: "evil.example"))
        #expect(!AppleServices.allows(trustd, host: "goog"))
    }

    /// Seen asking in the 0.3.0 runs. codesign's timestamp service gets its one host and nothing
    /// else, and the contacts sync only iCloud, as dataaccessd does.
    @Test func servicesSeenInTheZeroThreeRuns() {
        let timestamp = SigningIdentity(signingID: "com.apple.security.XPCTimeStampingService", teamID: nil)
        #expect(AppleServices.allows(timestamp, host: "timestamp.apple.com"))
        #expect(!AppleServices.allows(timestamp, host: "www.apple.com"))
        #expect(!AppleServices.allows(SigningIdentity(signingID: timestamp.signingID, teamID: "ABCDE12345"),
                                      host: "timestamp.apple.com"))
        let contacts = SigningIdentity(signingID: "com.apple.AddressBookSourceSync", teamID: nil)
        #expect(AppleServices.allows(contacts, host: "p404-contacts.icloud.com"))
        #expect(!AppleServices.allows(contacts, host: "www.googleapis.com"))
        let media = SigningIdentity(signingID: "com.apple.amsengagementd", teamID: nil)
        for host in ["amp-api.media.apple.com", "bag.itunes.apple.com", "apps.mzstatic.com"] {
            #expect(AppleServices.allows(media, host: host), "\(host)")
        }
        let categories = SigningIdentity(signingID: "com.apple.ctcategories.service", teamID: nil)
        #expect(AppleServices.allows(categories, host: "amp-api.apps.apple.com"))
        #expect(!AppleServices.allows(categories, host: "example.org"))
    }

    /// Seen in ask mode on the Mac on 3 and 4 November 2026, reaching only Apple's domains.
    @Test func servicesSeenOnTheThirdAndFourthOfNovember() {
        let seen: [(String, [String])] = [
            ("com.apple.amsondevicestoraged", ["bag.itunes.apple.com"]),
            ("com.apple.managedappdistributionagent", ["bag.itunes.apple.com"]),
            ("com.apple.AMPArtworkAgent", ["init.itunes.apple.com", "bag.itunes.apple.com"]),
            ("com.apple.iCloudHelper", ["setup.icloud.com", "p404-quota.icloud.com"]),
            ("com.apple.appleaccountd", ["setup.icloud.com"]),
            ("com.apple.FeatureAccessAgent", ["p404-quota.icloud.com"]),
            ("com.apple.icloud.searchpartyuseragent", ["gateway.icloud.com", "p404-fmipmobile.icloud.com"]),
            ("com.apple.findmy", ["p404-fmipmobile.icloud.com"]),
            ("com.apple.parsecd", ["api.smoot.apple.com"]),
            ("com.apple.parsec-fbf", ["swallow.apple.com"]),
            ("com.apple.AssetCacheLocatorService", ["lcdn-locator.apple.com"]),
            ("com.apple.SubmitDiagInfo", ["radarsubmissions.apple.com"]),
            ("com.apple.sbd", ["p404-escrowproxy.icloud.com"]),
            ("com.apple.CallHistorySyncHelper", ["init.ess.apple.com"]),
            ("com.apple.studentd", ["www.apple.com"]),
            ("com.apple.swcd", ["app-site-association.cdn-apple.com"]),
            ("com.apple.wallpaper.extension.aerials", ["configuration.apple.com", "sylvan.apple.com"]),
            ("com.apple.Spotlight-Settings.extension", ["stocks-data-service.apple.com"]),
        ]
        for (id, hosts) in seen {
            let service = SigningIdentity(signingID: id, teamID: nil)
            for host in hosts { #expect(AppleServices.allows(service, host: host), "\(id) \(host)") }
            // The same identifier from anyone else, or a host outside Apple's domains, gets nothing.
            #expect(!AppleServices.covers(SigningIdentity(signingID: id, teamID: "ABCDE12345")), "\(id)")
            for host in ["example.org", "apple.com.example.org", "www.icloud.com.evil.example"] {
                #expect(!AppleServices.allows(service, host: host), "\(id) \(host)")
            }
            // Partitioned iCloud hosts take the domain, since the partition differs between accounts;
            // every other entry keeps to the hosts seen.
            let exact = Set(AppleServices.table[id]?.filter { !$0.wildcard }.map(\.source) ?? [])
            if let partitioned = hosts.first(where: { $0.hasPrefix("p404-") }) {
                #expect(AppleServices.table[id]?.map(\.source) == ["*.icloud.com"], "\(id)")
                let another = "p31-" + partitioned.dropFirst("p404-".count)
                #expect(AppleServices.allows(service, host: another), "\(id) \(another)")
            } else {
                #expect(exact == Set(hosts) && AppleServices.table[id]?.count == hosts.count, "\(id)")
            }
        }
        // Siri and the suggestion services reach their own hosts, not Apple's web.
        for id in ["com.apple.assistantd", "com.apple.parsecd", "com.apple.Safari.SafeBrowsing", "com.apple.swcd"] {
            #expect(!AppleServices.allows(SigningIdentity(signingID: id, teamID: nil), host: "www.apple.com"), "\(id)")
        }
    }

    /// Asked about on the Mac from 12 November to 6 December 2026, each reaching only Apple's
    /// domains: 43 services that were not in the table, and hosts that 18 entries did not list.
    /// Each line is a service, hosts it was seen at, and its whole entry: the hosts seen, or the
    /// domain where a host carries a number that differs between accounts or regions.
    @Test func servicesSeenFromTheTwelfthOfNovemberToTheSixthOfDecember() {
        let seen: [(String, [String], [String])] = [
            ("com.apple.AppStore", ["amp-api.apps.apple.com", "search.itunes.apple.com", "is1-ssl.mzstatic.com", "xp.apple.com"],
             ["*.apple.com", "*.mzstatic.com"]),
            ("com.apple.AuthenticationServicesCore.AuthenticationServicesAgent", ["configuration.apple.com"], ["configuration.apple.com"]),
            ("com.apple.LookupViewService", ["lookup-api.apple.com"], ["lookup-api.apple.com"]),
            ("com.apple.MobileSoftwareUpdate.UpdateBrainService", ["gs.apple.com", "xp.apple.com"], ["gs.apple.com", "xp.apple.com"]),
            ("com.apple.Music", ["p37-buy.itunes.apple.com", "upp.itunes.apple.com", "amp-api-edge.music.apple.com", "s.mzstatic.com",
                                 "mask-api.icloud.com"],
             ["*.itunes.apple.com", "*.music.apple.com", "*.mzstatic.com", "mask-api.icloud.com"]),
            ("com.apple.Screen-Time-Settings.extension", ["itunes.apple.com", "is1-ssl.mzstatic.com"], ["itunes.apple.com", "*.mzstatic.com"]),
            ("com.apple.Software-Update-Settings.extension", ["xp.apple.com"], ["xp.apple.com"]),
            ("com.apple.SoftwareUpdateNotificationManager", ["xp.apple.com"], ["xp.apple.com"]),
            ("com.apple.StocksKitService", ["bag.itunes.apple.com", "fpinit.itunes.apple.com", "stocks-data-service.apple.com"],
             ["bag.itunes.apple.com", "fpinit.itunes.apple.com", "stocks-data-service.apple.com"]),
            ("com.apple.ValidUpdater", ["valid.apple.com"], ["valid.apple.com"]),
            ("com.apple.appstorecomponentsd",
             ["amp-api-edge.apps.apple.com", "amp-api-search-edge.apps.apple.com", "amp-api.apps.apple.com", "bag.itunes.apple.com",
              "configuration.apple.com", "fpinit.itunes.apple.com"],
             ["amp-api-edge.apps.apple.com", "amp-api-search-edge.apps.apple.com", "amp-api.apps.apple.com", "bag.itunes.apple.com",
              "configuration.apple.com", "fpinit.itunes.apple.com"]),
            ("com.apple.askpermissiond", ["bag.itunes.apple.com"], ["bag.itunes.apple.com"]),
            ("com.apple.betaenrollmentagent", ["bpapi.apple.com"], ["bpapi.apple.com"]),
            ("com.apple.campo", ["amp-api.apps.apple.com", "bag.itunes.apple.com"], ["amp-api.apps.apple.com", "bag.itunes.apple.com"]),
            ("com.apple.cloudphotod", ["configuration.apple.com"], ["configuration.apple.com"]),
            ("com.apple.devicecheckd", ["register.appattest.apple.com"], ["register.appattest.apple.com"]),
            ("com.apple.familycircled", ["setup.icloud.com"], ["setup.icloud.com"]),
            ("com.apple.fpassetmanagerd", ["fp-assets.cdn-apple.com", "silverbullet-external.itunes.apple.com"],
             ["fp-assets.cdn-apple.com", "silverbullet-external.itunes.apple.com"]),
            ("com.apple.gamed", ["bag.itunes.apple.com", "friend.gc.apple.com", "init.gc.apple.com", "profile.gc.apple.com",
                                 "static.gc.apple.com"], ["bag.itunes.apple.com", "*.gc.apple.com"]),
            ("com.apple.homed", ["configuration.apple.com"], ["configuration.apple.com"]),
            ("com.apple.iCloudNotificationAgent", ["p404-acsegateway.icloud.com", "setup.icloud.com"], ["*.icloud.com"]),
            ("com.apple.icloud.findmydeviced", ["p404-fmip.icloud.com"], ["*.icloud.com"]),
            ("com.apple.icloudwebd", ["setup.icloud.com"], ["setup.icloud.com"]),
            ("com.apple.installandsetup.systemmigrationd", ["swscan.apple.com"], ["swscan.apple.com"]),
            ("com.apple.knowledge-agent", ["configuration.apple.com"], ["configuration.apple.com"]),
            ("com.apple.managedappdistributiond", ["bag.itunes.apple.com"], ["bag.itunes.apple.com"]),
            ("com.apple.mediastream.mstreamd", ["p116-sharedstreams.icloud.com"], ["*.icloud.com"]),
            ("com.apple.mobile.NRDUpdated", ["xp.apple.com"], ["xp.apple.com"]),
            ("com.apple.mobile.softwareupdated", ["xp.apple.com"], ["xp.apple.com"]),
            ("com.apple.mobileactivationd", ["humb.apple.com"], ["humb.apple.com"]),
            ("com.apple.ndoagent", ["cdsassets.apple.com", "sse-ws-p189.apple.com"], ["cdsassets.apple.com", "sse-ws-p189.apple.com"]),
            ("com.apple.passd", ["smp-device-content.apple.com"], ["smp-device-content.apple.com"]),
            ("com.apple.remindd", ["configuration.apple.com"], ["configuration.apple.com"]),
            ("com.apple.sharingd", ["aidc.apple.com"], ["aidc.apple.com"]),
            ("com.apple.shazameventsd", ["bag.itunes.apple.com", "gateway-oblivious.apple.com", "shazam-events.cdn-apple.com", "apple-relay.cloudflare.com"],
             ["bag.itunes.apple.com", "gateway-oblivious.apple.com", "shazam-events.cdn-apple.com", "apple-relay.cloudflare.com"]),
            ("com.apple.siriknowledged", ["p404-fmipmobile.icloud.com"], ["*.icloud.com"]),
            ("com.apple.stocks", ["bag.itunes.apple.com", "gateway.icloud.com"], ["bag.itunes.apple.com", "gateway.icloud.com"]),
            ("com.apple.storekitagent", ["bag.itunes.apple.com", "sandbox.itunes.apple.com"],
             ["bag.itunes.apple.com", "sandbox.itunes.apple.com"]),
            ("com.apple.swtransparencyd", ["kttcc-prod.ess.apple.com"], ["kttcc-prod.ess.apple.com"]),
            ("com.apple.translationd", ["sequoia.cdn-apple.com"], ["sequoia.cdn-apple.com"]),
            ("com.apple.unilog.SafariSearchUploadWorker", ["chickadee.smoot.apple.com"], ["chickadee.smoot.apple.com"]),
            ("com.apple.weatherd", ["tether.edge.apple", "weather-edge.apple.com"], ["tether.edge.apple", "weather-edge.apple.com"]),
            ("com.apple.webprivacyd", ["wps.apple.com"], ["wps.apple.com"]),
            // Entries of November that December widened.
            ("com.apple.AMPLibraryAgent",
             ["init.itunes.apple.com", "bag.itunes.apple.com", "fpinit.itunes.apple.com", "musicstatus.itunes.apple.com",
              "p37-buy.itunes.apple.com", "pd.itunes.apple.com", "s.mzstatic.com"], ["*.itunes.apple.com", "s.mzstatic.com"]),
            ("com.apple.Safari.SafeBrowsing",
             ["websitereview.corp.apple.com", "configuration.apple.com", "mask.icloud.com", "token.safebrowsing.apple",
              "proxy.safebrowsing.apple", "ohttp-relay1.fastly-edge.com", "apple-relay.cloudflare.com"],
             ["websitereview.corp.apple.com", "configuration.apple.com", "mask.icloud.com", "token.safebrowsing.apple",
              "proxy.safebrowsing.apple", "ohttp-relay1.fastly-edge.com", "apple-relay.cloudflare.com"]),
            ("com.apple.amsaccountsd",
             ["bag.itunes.apple.com", "amp-account.itunes.apple.com", "fpinit.itunes.apple.com", "ts.itunes.apple.com",
              "s.mzstatic.com", "xp.apple.com"],
             ["bag.itunes.apple.com", "amp-account.itunes.apple.com", "fpinit.itunes.apple.com", "ts.itunes.apple.com",
              "s.mzstatic.com", "xp.apple.com"]),
            ("com.apple.ap.adprivacyd", ["bag.itunes.apple.com", "partiality.itunes.apple.com", "cf.iadsdk.apple.com"],
             ["bag.itunes.apple.com", "partiality.itunes.apple.com", "cf.iadsdk.apple.com"]),
            ("com.apple.ap.promotedcontentd", ["device-config.pcms.apple.com", "sas.pcms.apple.com", "iadsdk.apple.com", "bag.itunes.apple.com"],
             ["device-config.pcms.apple.com", "sas.pcms.apple.com", "iadsdk.apple.com", "bag.itunes.apple.com"]),
            ("com.apple.assistantd", ["api2.smoot.apple.com", "api-glb-asae1b.smoot.apple.com", "bag.itunes.apple.com"],
             ["*.smoot.apple.com", "bag.itunes.apple.com"]),
            ("com.apple.cloudtelemetryd", ["gateway.icloud.com", "metrics.icloud.com"], ["gateway.icloud.com", "metrics.icloud.com"]),
            ("com.apple.ctcategories.service", ["amp-api.apps.apple.com", "bag.itunes.apple.com", "s.mzstatic.com"],
             ["*.apple.com", "s.mzstatic.com"]),
            ("com.apple.findmy.findmylocateagent", ["gateway.icloud.com", "p404-fmfmobile.icloud.com"], ["*.icloud.com"]),
            ("com.apple.helpd", ["cds.apple.com", "help.apple.com", "ipcdn.apple.com"], ["cds.apple.com", "help.apple.com", "ipcdn.apple.com"]),
            ("com.apple.itunescloudd",
             ["bag.itunes.apple.com", "musicstatus.itunes.apple.com", "radio.itunes.apple.com", "sf-api-token-service.itunes.apple.com",
              "amp-api.music.apple.com", "apps.mzstatic.com", "s.mzstatic.com"],
             ["*.itunes.apple.com", "amp-api.music.apple.com", "apps.mzstatic.com", "s.mzstatic.com"]),
            ("com.apple.jetpackassetd", ["bag.itunes.apple.com", "apps.mzstatic.com", "sb.music.apple.com"],
             ["bag.itunes.apple.com", "apps.mzstatic.com", "sb.music.apple.com"]),
            ("com.apple.networkserviceproxy", ["mask-api.icloud.com", "gateway.icloud.com", "tether.edge.apple"],
             ["mask-api.icloud.com", "gateway.icloud.com", "tether.edge.apple"]),
            ("com.apple.photoanalysisd", ["bag.itunes.apple.com", "gsp36-ssl.ls.apple.com", "gsp51-ssl.ls.apple.com"],
             ["bag.itunes.apple.com", "*.ls.apple.com"]),
            ("com.apple.privatecloudcomputed", ["gateway-oblivious.apple.com", "apple-relay.fastly-edge.com", "apple-relay.cloudflare.com"],
             ["gateway-oblivious.apple.com", "apple-relay.fastly-edge.com", "apple-relay.cloudflare.com"]),
            ("com.apple.rtcreportingd", ["pancake.apple.com", "metrics.icloud.com"], ["pancake.apple.com", "metrics.icloud.com"]),
            ("com.apple.systempreferences.AppleIDSettings", ["gsa.apple.com", "p404-acsegateway.icloud.com"], ["gsa.apple.com", "*.icloud.com"]),
            ("com.apple.transparencyd", ["kt-prod.ess.apple.com", "init-kt.apple.com"], ["kt-prod.ess.apple.com", "init-kt.apple.com"]),
        ]
        #expect(seen.count == 43 + 18)
        for (id, hosts, entry) in seen {
            let service = SigningIdentity(signingID: id, teamID: nil)
            for host in hosts { #expect(AppleServices.allows(service, host: host), "\(id) \(host)") }
            #expect(Set(AppleServices.table[id]?.map(\.source) ?? []) == Set(entry) && AppleServices.table[id]?.count == entry.count, "\(id)")
            // The same identifier from anyone else, or a host outside the entry, gets nothing.
            #expect(!AppleServices.covers(SigningIdentity(signingID: id, teamID: "ABCDE12345")), "\(id)")
            for host in ["example.org", "apple.com.example.org", "www.icloud.com.evil.example", "evil.fastly-edge.com",
                         "cloudflare.com"] {
                #expect(!AppleServices.allows(service, host: host), "\(id) \(host)")
            }
        }
        // A relay is its service's alone: no other service reaches it, and no service reaches
        // another host of the relay's company. Shazam's events daemon, seen at one relay 3 times
        // and asked about until 6 December 2026, reaches that one and neither of the others.
        let safeBrowsing = SigningIdentity(signingID: "com.apple.Safari.SafeBrowsing", teamID: nil)
        let privateCloud = SigningIdentity(signingID: "com.apple.privatecloudcomputed", teamID: nil)
        let shazam = SigningIdentity(signingID: "com.apple.shazameventsd", teamID: nil)
        #expect(AppleServices.allows(privateCloud, host: "apple-relay.fastly-edge.com"))
        #expect(!AppleServices.allows(safeBrowsing, host: "apple-relay.fastly-edge.com"))
        #expect(!AppleServices.allows(privateCloud, host: "ohttp-relay1.fastly-edge.com"))
        #expect(AppleServices.allows(shazam, host: "apple-relay.cloudflare.com"))
        #expect(!AppleServices.allows(shazam, host: "apple-relay.fastly-edge.com"))
        #expect(!AppleServices.allows(shazam, host: "ohttp-relay1.fastly-edge.com"))
        for id in ["com.apple.cloudd", "com.apple.akd", "com.apple.appstoreagent", "com.apple.accountsd"] {
            let other = SigningIdentity(signingID: id, teamID: nil)
            for relay in ["apple-relay.cloudflare.com", "apple-relay.fastly-edge.com", "ohttp-relay1.fastly-edge.com"] {
                #expect(!AppleServices.allows(other, host: relay), "\(id) \(relay)")
            }
        }
        // Left out though seen at Apple's hosts only: Safari's helpers and the shortcuts runner.
        for id in ["com.apple.Safari.PasswordBreachAgent", "com.apple.SafariPlatformSupport.Helper",
                   "com.apple.WorkflowKit.BackgroundShortcutRunner"] {
            #expect(!AppleServices.covers(SigningIdentity(signingID: id, teamID: nil)), "\(id)")
        }
    }
}

// MARK: - The policy

/// Lines: 3 for the agent, 8 for Tailscale's `*` rule, 13 for a rule naming one iCloud host for cloudd.
/// Line 2 is free for `apple_services`.
private func servicesRules(_ line2: String = "") -> String {
    """
    mode = "block-all"
    \(line2)
    [[allow]]
    app = "com.example.agent"
    team = "ABCDE12345"
    hosts = ["api.example.com"]

    [[allow]]
    app = "io.tailscale.ipn.macsys.network-extension"
    team = "W5364U7YZB"
    hosts = ["*"]

    [[allow]]
    app = "com.apple.cloudd"
    hosts = ["gateway.icloud.com"]
    """
}

private func snapshot(_ mode: Mode, _ line2: String = "") throws -> ProviderConfiguration {
    try ProviderConfiguration(generation: 3, mode: mode, configText: servicesRules(line2))
}

private func signed(_ id: String, _ team: String?) -> IdentityResolution {
    .verified(SigningIdentity(signingID: id, teamID: team))
}

private let agent = signed("com.example.agent", "ABCDE12345")
private let probe = signed("com.valentorassa.blackice.probe", "ABCDE12345")
private let cloudd = signed("com.apple.cloudd", nil)
private let fakeCloudd = signed("com.apple.cloudd", "ABCDE12345")
private let apsd = signed("com.apple.apsd", nil)
private let trustd = signed("com.apple.trustd", nil)
private let curl = signed("com.apple.curl", nil)
private let tailscale = signed("io.tailscale.ipn.macsys.network-extension", "W5364U7YZB")
private let address = "17.248.1.1"

private func flow(_ identity: IdentityResolution, _ host: String?, port: UInt16? = 443, tcp: Bool = true,
                  address: String? = address) -> FlowFacts {
    FlowFacts(direction: .outbound, identity: identity, internetSocket: true, tcp: tcp, hostname: host, port: port,
              remoteAddress: address.flatMap(IPAddress.init))
}

private func answering(_ check: AddressCheck) -> PolicyContext {
    PolicyContext(approved: { _, _ in false }, address: { _, _ in check })
}
private var matching: PolicyContext { answering(.match) }
private var mismatching: PolicyContext { answering(.mismatch) }
/// Nothing looked up yet: any host check would ask for a lookup first.
private var unknown: PolicyContext { answering(.unknown) }

private func decide(_ facts: FlowFacts, _ snapshot: ProviderConfiguration, _ context: PolicyContext = matching) -> FlowVerdict {
    FilterPolicy.decide(facts, snapshot: snapshot, context: context)
}

struct AppleServicesPolicyTests {
    @Test func blockAllAllowsApplePlatformServicesToTheirHosts() throws {
        let blockAll = try snapshot(.blockAll)
        let cases: [(FlowFacts, FlowVerdict)] = [
            // On the TLS port the server name is read before the flow passes.
            (flow(cloudd, "p01-ckdatabase.icloud.com"), .readServerName),
            (flow(cloudd, "cvws.icloud-content.com", port: 8443), .allow(reason: "apple_service")),
            // A rule that names the host comes first.
            (flow(cloudd, "gateway.icloud.com", port: 8443), .allow(reason: "rule_line_13")),
            (flow(cloudd, "example.org"), .drop(reason: "no_rule")),
            // The same signing identifier with a Team ID is not Apple's code.
            (flow(fakeCloudd, "p01-ckdatabase.icloud.com"), .drop(reason: "no_rule")),
            (flow(fakeCloudd, "gateway.icloud.com"), .drop(reason: "no_rule")),
            (flow(apsd, "12-courier.push.apple.com", port: 5223), .allow(reason: "apple_service")),
            (flow(apsd, "www.apple.com"), .drop(reason: "no_rule")),
            (flow(trustd, "ocsp.digicert.com", port: 80), .allow(reason: "apple_service")),
            (flow(trustd, "evil.example", port: 80), .drop(reason: "no_rule")),
            // curl and the other general-purpose tools are not covered, even to Apple's hosts.
            (flow(curl, "gateway.icloud.com"), .drop(reason: "no_rule")),
            (flow(curl, "www.apple.com"), .drop(reason: "no_rule")),
            (flow(signed("com.apple.nsurlsessiond", nil), "www.apple.com"), .drop(reason: "no_rule")),
            (flow(signed("com.apple.Safari", nil), "www.apple.com"), .drop(reason: "no_rule")),
            // No host name: block-all reads the TLS server name for a covered service, as for a rule.
            (flow(apsd, nil), .readServerName),
            (flow(apsd, nil, tcp: false), .drop(reason: "no_host")),
            (flow(curl, nil), .drop(reason: "no_rule")),
            (flow(fakeCloudd, nil), .drop(reason: "no_rule")),
        ]
        for (facts, expected) in cases {
            #expect(decide(facts, blockAll) == expected, "\(facts)")
        }
        for id in generalPurpose {
            // The resolver on port 443 is its encrypted DNS, dropped as such.
            let reason = id == FilterPolicy.systemResolver.signingID ? "encrypted_dns" : "no_rule"
            #expect(decide(flow(signed(id, nil), "gateway.icloud.com"), blockAll) == .drop(reason: reason), "\(id)")
        }
    }

    @Test func theAddressIsCheckedLikeARule() throws {
        let blockAll = try snapshot(.blockAll)
        let facts = flow(cloudd, "p01-ckdatabase.icloud.com")
        #expect(decide(facts, blockAll, unknown) == .resolveHost("p01-ckdatabase.icloud.com"))
        #expect(decide(facts, blockAll, mismatching) == .drop(reason: "address_mismatch;no_dns_names"))
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com", address: nil), blockAll) == .drop(reason: "no_address"))
        let ask = try snapshot(.ask)
        // Ask mode drops it too: an approval would not release a flow whose address mismatches.
        #expect(decide(facts, ask, mismatching) == .drop(reason: "address_mismatch;no_dns_names"))
    }

    @Test func serverNameOfAHeldServiceFlow() throws {
        let blockAll = try snapshot(.blockAll)
        let held = flow(apsd, nil)
        #expect(FilterPolicy.decide(held, serverName: .serverName("1-courier.push.apple.com"), snapshot: blockAll, context: matching)
            == .allow(reason: "apple_service;server_name"))
        #expect(FilterPolicy.decide(held, serverName: .serverName("evil.example"), snapshot: blockAll, context: matching)
            == .drop(reason: "no_rule"))
        // With a host name from the system, the hello must name that host or another one the table covers.
        let named = flow(cloudd, "p01-ckdatabase.icloud.com")
        #expect(FilterPolicy.decide(named, serverName: .serverName("p01-ckdatabase.icloud.com"), snapshot: blockAll,
                                    context: matching) == .allow(reason: "apple_service;server_name"))
        #expect(FilterPolicy.decide(named, serverName: .serverName("gateway.icloud.com"), snapshot: blockAll,
                                    context: matching) == .allow(reason: "rule_line_13;server_name"))
        #expect(FilterPolicy.decide(named, serverName: .serverName("evil.example"), snapshot: blockAll, context: matching)
            == .drop(reason: "server_name_mismatch"))
    }

    @Test func askModeDoesNotAskAboutCoveredServices() throws {
        let ask = try snapshot(.ask)
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com", port: 8443), ask) == .allow(reason: "apple_service"))
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com"), ask) == .readServerName)
        #expect(decide(flow(fakeCloudd, "p01-ckdatabase.icloud.com"), ask) == .ask(reason: "no_rule", addressMatches: true))
        #expect(decide(flow(curl, "gateway.icloud.com"), ask) == .ask(reason: "no_rule", addressMatches: true))
        #expect(decide(flow(cloudd, "example.org"), ask) == .ask(reason: "no_rule", addressMatches: true))
    }

    @Test func appleServicesFalseTurnsTheTableOff() throws {
        let blockAll = try snapshot(.blockAll, "apple_services = false")
        #expect(!blockAll.config.appleServices)
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com"), blockAll) == .drop(reason: "no_rule"))
        #expect(decide(flow(apsd, "12-courier.push.apple.com"), blockAll) == .drop(reason: "no_rule"))
        #expect(decide(flow(apsd, nil), blockAll) == .drop(reason: "no_rule"))
        // Rules still count.
        #expect(decide(flow(cloudd, "gateway.icloud.com", port: 8443), blockAll) == .allow(reason: "rule_line_13"))
        #expect(decide(flow(cloudd, nil), blockAll) == .readServerName)
        let ask = try snapshot(.ask, "apple_services = false")
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com"), ask) == .ask(reason: "no_rule", addressMatches: true))
        // Written out as true, it is the default.
        let explicit = try snapshot(.blockAll, "apple_services = true")
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com", port: 8443), explicit) == .allow(reason: "apple_service"))
    }

    @Test func acceptAllIsUnchanged() throws {
        let acceptAll = try snapshot(.acceptAll)
        #expect(decide(flow(cloudd, "p01-ckdatabase.icloud.com"), acceptAll) == .allow(reason: "accept_all"))
        #expect(decide(flow(curl, nil), acceptAll) == .allow(reason: "accept_all"))
    }
}

struct AnyHostRulePolicyTests {
    @Test func aStarRuleAllowsEverythingItsAppDoesInBlockAllAndAsk() throws {
        for mode in [Mode.blockAll, .ask] {
            let rules = try snapshot(mode)
            // Nothing is looked up (the context would answer resolveHost) and no TLS is read.
            let cases: [FlowFacts] = [
                // Tailscale's DNS proxy forwarding a lookup to 100.100.100.100, by address.
                flow(tailscale, nil, port: 53, tcp: false, address: "100.100.100.100"),
                flow(tailscale, nil, port: 41641, tcp: false, address: "198.51.100.20"),
                flow(tailscale, nil, port: 443, address: "198.51.100.20"),
                flow(tailscale, "derp11e.tailscale.com"),
                flow(tailscale, "derp11e.tailscale.com", address: nil),
                flow(tailscale, nil, port: nil, address: nil),
                flow(tailscale, "bad host"),
            ]
            for facts in cases {
                #expect(decide(facts, rules, unknown) == .allow(reason: "rule_line_8"), "\(mode) \(facts)")
                #expect(decide(facts, rules, mismatching) == .allow(reason: "rule_line_8"), "\(mode) \(facts)")
            }
            #expect(FilterPolicy.decide(flow(tailscale, nil), serverName: .serverName("anything.example"),
                                        snapshot: rules, context: unknown) == .allow(reason: "rule_line_8"))
        }
    }

    @Test func aStarRuleForAnotherAppDoesNotApply() throws {
        let blockAll = try snapshot(.blockAll)
        let ask = try snapshot(.ask)
        let dns = { (identity: IdentityResolution) in flow(identity, nil, port: 53, tcp: false, address: "100.100.100.100") }
        // Same signing identifier, another team or none.
        for impostor in [signed("io.tailscale.ipn.macsys.network-extension", "ZZZZZ99999"),
                         signed("io.tailscale.ipn.macsys.network-extension", nil)] {
            #expect(decide(dns(impostor), blockAll) == .drop(reason: "no_rule"))
            #expect(decide(dns(impostor), ask) == .drop(reason: "no_host"))
            #expect(decide(flow(impostor, "derp11e.tailscale.com"), blockAll) == .drop(reason: "no_rule"))
        }
        // Other apps keep their own rules and checks.
        #expect(decide(dns(agent), blockAll) == .drop(reason: "no_host"))
        #expect(decide(dns(probe), blockAll) == .drop(reason: "no_rule"))
        #expect(decide(dns(probe), ask) == .drop(reason: "no_host"))
        #expect(decide(flow(agent, "api.example.com"), blockAll, mismatching) == .drop(reason: "address_mismatch;no_dns_names"))
        #expect(decide(flow(.adHoc(cdhash: testCDHash), nil, port: 53, tcp: false), ask) == .drop(reason: "no_host"))
    }

    @Test func aStarRuleDoesNotDependOnAppleServices() throws {
        let blockAll = try snapshot(.blockAll, "apple_services = false")
        #expect(decide(flow(tailscale, nil, port: 53, tcp: false), blockAll, unknown) == .allow(reason: "rule_line_8"))
        #expect(decide(flow(tailscale, nil), try snapshot(.acceptAll)) == .allow(reason: "accept_all"))
    }
}
