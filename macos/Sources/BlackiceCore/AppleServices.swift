// macOS's own services, allowed without a rule unless blackice.toml says `apple_services = false`.
//
// The first ask-mode runs on a Mac (3 November 2026) paused iCloud, CalDAV, Software Update, Maps and
// AuthKit, then dropped them at the deadline, and the user's own events were a few among dozens. This
// table lets those services through in ask and block-all. It maps a signing identifier to the hosts
// that service may reach. An entry counts only when both hold:
// - the flow's identity is verified Apple platform code: a signing identity with no Team ID, which
//   CodeIdentity gives only to code that satisfies `anchor apple` (signed by Apple itself; the CLI
//   shows it as "apple/<id>"). Third-party code that calls itself com.apple.something has a Team ID,
//   and so do Apple's developer tools installed with the Command Line Tools (git, python3 and
//   swift-frontend carry Team ID 59GAB85EFG), so neither matches;
// - the host matches one of the entry's patterns and the flow's address is among the host's answers
//   from the system resolver, the same check an [[allow]] rule gets.
// A flow it allows is logged with the reason `apple_service`. Rules come first, so a rule's line
// still shows in the log when a rule also covers the flow.
//
// Beside the table, three of Apple's daemons reach the owner's other devices at link-local
// addresses with no rule and no host name (`peers`, at the end of this file), logged as
// `apple_service;link_local`. The same switch turns both off.
//
// Never here: code that runs commands or fetches URLs on someone else's behalf. curl, nscurl,
// python3, perl, ruby, the shells, ssh, scp, nc, git, osascript, Safari, WebKit's networking process
// and nsurlsessiond (which downloads for any app) are left out, and AppleServicesTests checks it. An
// agent that uses them still needs a rule or an approval. Left out for the same reason in December
// 2026, though they were seen reaching only Apple's domains: the service that runs the user's
// shortcuts in the background, which fetch any URL, and two helpers of Safari, of which only the
// Safe Browsing service is here.
//
// Accounts of other providers: accountsd signs in to the accounts the user adds (Google's among
// them), and dataaccessd and the contacts sync fetch what those accounts hold. Each gets Apple's
// hosts only, the iTunes Store's for accountsd and iCloud's for the other two, so such an account
// still needs a rule. Until 6 December 2026 accountsd was not here at all.
//
// Where each entry comes from:
// - "Mac": seen in the daemon's event log (events.jsonl) during ask-mode runs on a MacBook Air with
//   macOS 27.0.1, from 3 November 2026; the runs are named in parentheses after the first ones. The
//   seen host is widened to the Apple domain the service uses (ls.apple.com to *.apple.com, for
//   example), or kept alone where the service needs no other ("only that host"). An iCloud host
//   that starts with pNNN- names the account's partition (p404 on that Mac), which differs between
//   accounts, so an entry that saw one takes *.icloud.com. "Mac (12 November–6 December 2026)" is
//   the second pass over that log, for 1.2.2: in those weeks the agent was asked about 43 services
//   that reached only Apple's domains and were not here, and about hosts on Apple's domains that
//   18 entries did not list, 226 of the 1,730 questions of 1 to 6 December. It approved nearly all
//   of them, and the rest timed out while the Mac slept.
// - "Apple": the hosts Apple lists for that feature in "Use Apple products on enterprise networks"
//   (support.apple.com/101555).
// - "known": a well-known macOS service whose signing identifier was read with `codesign -dv` on the
//   same Mac, with the Apple domains it is known to use.
// Some flows carry the name a host's CNAME points to rather than the host itself (geod's akadns.net
// host on the Mac), so iCloud entries also list apple-dns.net and update entries aaplimg.com, both
// Apple's own domains for those targets.
//
// Relays: Safe Browsing, Private Cloud Compute and Shazam's events daemon send their requests
// through a relay that another company runs (Oblivious HTTP), so that Apple does not learn who
// asks, and the relay's host is on that company's domain. From 12 November to 6 December 2026 the
// agent approved those hosts 23 times and denied them 28 for the first two; Shazam's daemon was
// seen at one of them 3 times from 6 November, denied each time. Since 1.3.0 each of the three
// services gets the exact relay hosts it was seen to use, with no pattern, and no other service
// gets them (decided on 6 December 2026).
//
// Storage: iCloud may keep data in other companies' data centers as well as Apple's ("About
// third-party data centers" in Apple's iCloud data security overview, support.apple.com/102651),
// and cloudd fetches the contents of files from hosts on those companies' domains. On the Mac it
// was seen at two: one of Google Cloud Storage, 21 times from 5 to 7 November 2026 (approved
// twice, denied 15 times), and one of Amazon S3, 8 times on 5 and 6 December (approved twice,
// denied once, 5 timed out). Since 1.3.0 cloudd gets those two hosts, whole: a pattern on such a
// domain would cover anyone's storage there. The names carry a region and a number, so an account
// whose files are kept elsewhere is still asked about.
//
// The certificate checks' hosts, the relays and the storage hosts are the only ones here outside
// Apple's domains, and AppleServicesTests holds the list.
//
// Certificate checks: trustd (and ocspd, which macOS 27 still ships) fetch OCSP responses, CRLs and
// missing intermediate certificates from the URLs inside the certificate being checked. They get a
// fixed list of certificate authority hosts, not "any host on port 80": since a certificate names its
// own URLs, any app could make trustd fetch from a host of its choosing by evaluating a certificate it
// made, which would be a way out for data in block-all. A CA missing from the list is asked about in
// ask mode and dropped in block-all. Apple's default revocation check is best effort, so mostly that
// costs a revocation answer; a server that leaves out an intermediate certificate, which trustd would
// have fetched, fails the trust check.

public enum AppleServices {
    /// Hosts for certificate checks: Apple's own, the others Apple lists for certificate validation
    /// (DigiCert, Entrust), and the CAs that issue most public TLS certificates.
    static let certificateHosts = [
        "*.apple.com",                                      // ocsp, ocsp2, crl, valid, certs.apple.com
        "*.digicert.com", "ocsp.digicert.cn",               // Apple; also GeoTrust, RapidSSL, Thawte
        "*.entrust.net",                                    // Apple
        "*.lencr.org",                                      // Let's Encrypt
        "*.sectigo.com", "*.usertrust.com", "*.comodoca.com", // Sectigo
        "*.globalsign.com",                                 // GlobalSign
        "*.godaddy.com", "*.starfieldtech.com",             // GoDaddy, Starfield
        "pki.goog", "*.pki.goog",                           // Google Trust Services
        "*.amazontrust.com",                                // Amazon
        "*.msocsp.com", "oneocsp.microsoft.com", "crl.microsoft.com", "www.microsoft.com", // Microsoft
    ]

    /// Signing identifier (Apple platform code only) and host patterns, sorted by identifier.
    static let entries: [(signingID: String, hosts: [String])] = [
        // Mac (0.3 runs, 3–4 November 2026): init.itunes.apple.com, bag.itunes.apple.com. Music's
        // artwork. Only those hosts.
        ("com.apple.AMPArtworkAgent", ["init.itunes.apple.com", "bag.itunes.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): init.itunes.apple.com, bag.itunes.apple.com. Music's library.
        // Mac (12 November–6 December 2026): fpinit, musicstatus, p37-buy and pd under itunes.apple.com,
        // and s.mzstatic.com. The number in p37-buy differs between accounts, so the entry takes the iTunes
        // Store's domain.
        ("com.apple.AMPLibraryAgent", ["*.itunes.apple.com", "s.mzstatic.com"]),
        // Mac (0.3.0 runs): p404-contacts.icloud.com. iCloud contacts only: like dataaccessd, it also
        // syncs any other account the user adds, which needs a rule.
        ("com.apple.AddressBookSourceSync", ["*.icloud.com", "*.apple-dns.net"]),
        // Mac (12 November–6 December 2026): thirteen hosts under apple.com and mzstatic.com
        // (amp-api.apps.apple.com, search.itunes.apple.com, is1-ssl.mzstatic.com and others). The App Store
        // app, as appstoreagent.
        ("com.apple.AppStore", ["*.apple.com", "*.mzstatic.com"]),
        // Mac (0.3 runs, 3–4 November 2026): lcdn-locator.apple.com. Finds a content cache on the
        // network. Only that host.
        ("com.apple.AssetCacheLocatorService", ["lcdn-locator.apple.com"]),
        // Mac (12 November–6 December 2026): configuration.apple.com. The agent behind sign-in sheets and
        // passkeys. Only that host.
        ("com.apple.AuthenticationServicesCore.AuthenticationServicesAgent", ["configuration.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): init.ess.apple.com. Call history sync. Only that host.
        ("com.apple.CallHistorySyncHelper", ["init.ess.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): p404-quota.icloud.com. iCloud features of the account.
        ("com.apple.FeatureAccessAgent", ["*.icloud.com"]),
        // Mac (12 November–6 December 2026): lookup-api.apple.com. The Look Up panel. Only that host.
        ("com.apple.LookupViewService", ["lookup-api.apple.com"]),
        // Mac (12 November–6 December 2026): gs.apple.com, xp.apple.com. A service of Software Update. Only
        // those hosts.
        ("com.apple.MobileSoftwareUpdate.UpdateBrainService", ["gs.apple.com", "xp.apple.com"]),
        // Mac (12 November–6 December 2026): eight hosts under itunes.apple.com (bag, init, fpinit,
        // musicstatus, p37-buy, se2, sync, upp), amp-api.music.apple.com and amp-api-edge.music.apple.com,
        // s.mzstatic.com and mask-api.icloud.com. The Music app. The number in p37-buy differs between
        // accounts, so the entry takes the iTunes Store's and Music's domains.
        ("com.apple.Music", ["*.itunes.apple.com", "*.music.apple.com", "*.mzstatic.com",
                             "mask-api.icloud.com"]),
        // Mac (0.3 runs, 3–4 November 2026): websitereview.corp.apple.com. Safari's Safe Browsing service,
        // not Safari or WebKit, which fetch any URL. Mac (12 November–6 December 2026):
        // configuration.apple.com, mask.icloud.com, token.safebrowsing.apple, proxy.safebrowsing.apple, and
        // its two relays (see "Relays" at the top of this file). Only those hosts.
        ("com.apple.Safari.SafeBrowsing", ["websitereview.corp.apple.com", "configuration.apple.com",
                                           "mask.icloud.com", "token.safebrowsing.apple",
                                           "proxy.safebrowsing.apple", "ohttp-relay1.fastly-edge.com",
                                           "apple-relay.cloudflare.com"]),
        // Mac (12 November–6 December 2026): itunes.apple.com, is1-ssl.mzstatic.com. Screen Time's
        // settings, for the names and icons of apps; the artwork hosts are numbered.
        ("com.apple.Screen-Time-Settings.extension", ["itunes.apple.com", "*.mzstatic.com"]),
        // Mac (12 November–6 December 2026): xp.apple.com. Software Update's settings. Only that host.
        ("com.apple.Software-Update-Settings.extension", ["xp.apple.com"]),
        // Mac (12 November–6 December 2026): xp.apple.com. Software Update's notifications. Only that host.
        ("com.apple.SoftwareUpdateNotificationManager", ["xp.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): stocks-data-service.apple.com. Spotlight's settings.
        // Only that host.
        ("com.apple.Spotlight-Settings.extension", ["stocks-data-service.apple.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com, fpinit.itunes.apple.com,
        // stocks-data-service.apple.com. Stocks' data service. Only those hosts.
        ("com.apple.StocksKitService", ["bag.itunes.apple.com", "fpinit.itunes.apple.com",
                                        "stocks-data-service.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): radarsubmissions.apple.com. Diagnostics the user
        // chose to share. Only that host.
        ("com.apple.SubmitDiagInfo", ["radarsubmissions.apple.com"]),
        // Mac (12 November–6 December 2026): valid.apple.com. The updater of the revocation data trustd
        // checks certificates against. Only that host.
        ("com.apple.ValidUpdater", ["valid.apple.com"]),
        // Mac (4 December 2026): bag.itunes.apple.com, p37-buy.itunes.apple.com, both approved. It signs in
        // to the accounts the user adds, Google's among them, and was seen at www.googleapis.com for one:
        // those need a rule. The number in p37-buy differs between accounts, so the entry takes the
        // iTunes Store's domain, and nothing else.
        ("com.apple.accountsd", ["*.itunes.apple.com"]),
        // Mac: gsas.apple.com. AuthKit, Apple Account sign-in.
        ("com.apple.akd", ["*.apple.com", "*.icloud.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com. Apple Media Services accounts. Mac (12
        // November–6 December 2026): amp-account, fpinit and ts under itunes.apple.com, s.mzstatic.com,
        // xp.apple.com. Only those hosts.
        ("com.apple.amsaccountsd", ["bag.itunes.apple.com", "amp-account.itunes.apple.com",
                                    "fpinit.itunes.apple.com", "ts.itunes.apple.com", "s.mzstatic.com",
                                    "xp.apple.com"]),
        // Mac (0.3.0 runs): amp-api.media.apple.com, bag.itunes.apple.com, xp.apple.com,
        // apps.mzstatic.com. Apple Media Services, behind the App Store, Music and TV.
        ("com.apple.amsengagementd", ["*.apple.com", "*.mzstatic.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com. Apple Media Services storage.
        // Only that host.
        ("com.apple.amsondevicestoraged", ["bag.itunes.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com, partiality.itunes.apple.com. Apple's ad
        // privacy service. Mac (12 November–6 December 2026): cf.iadsdk.apple.com. Only those hosts.
        ("com.apple.ap.adprivacyd", ["bag.itunes.apple.com", "partiality.itunes.apple.com",
                                     "cf.iadsdk.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): device-config.pcms.apple.com. Apple's promoted content. Mac
        // (12 November–6 December 2026): sas.pcms.apple.com, iadsdk.apple.com, bag.itunes.apple.com. Only
        // those hosts.
        ("com.apple.ap.promotedcontentd", ["device-config.pcms.apple.com", "sas.pcms.apple.com",
                                           "iadsdk.apple.com", "bag.itunes.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): setup.icloud.com. The Apple Account. Only that host.
        ("com.apple.appleaccountd", ["setup.icloud.com"]),
        // known: App Store downloads and updates. Apple: App Store hosts.
        ("com.apple.appstoreagent", ["*.apple.com", "*.mzstatic.com", "*.cdn-apple.com"]),
        // Mac (12 November–6 December 2026): three hosts under apps.apple.com, bag.itunes.apple.com,
        // configuration.apple.com and fpinit.itunes.apple.com. The App Store's pieces inside other apps.
        // Only those hosts.
        ("com.apple.appstorecomponentsd", ["amp-api-edge.apps.apple.com", "amp-api-search-edge.apps.apple.com",
                                           "amp-api.apps.apple.com", "bag.itunes.apple.com",
                                           "configuration.apple.com", "fpinit.itunes.apple.com"]),
        // known: the App Store's other daemon, as appstoreagent. Apple: App Store hosts.
        ("com.apple.appstored", ["*.apple.com", "*.mzstatic.com", "*.cdn-apple.com"]),
        // Apple: push notifications, *.push.apple.com.
        ("com.apple.apsd", ["*.push.apple.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com. Ask to Buy. Only that host.
        ("com.apple.askpermissiond", ["bag.itunes.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): api2.smoot.apple.com. Siri. Mac (12 November–6 December 2026):
        // api-glb-asae1b.smoot.apple.com, a host named for a region, so the entry takes smoot.apple.com;
        // and bag.itunes.apple.com.
        ("com.apple.assistantd", ["*.smoot.apple.com", "bag.itunes.apple.com"]),
        // Mac (12 November–6 December 2026): bpapi.apple.com. Enrolment in beta software. Only that host.
        ("com.apple.betaenrollmentagent", ["bpapi.apple.com"]),
        // Mac (12 November–6 December 2026): amp-api.apps.apple.com, bag.itunes.apple.com. The Siri AI app
        // (/System/Applications). Only those hosts.
        ("com.apple.campo", ["amp-api.apps.apple.com", "bag.itunes.apple.com"]),
        // known: captive portal detection.
        ("com.apple.captiveagent", ["captive.apple.com"]),
        // Mac: gateway.icloud.com. Apple: iCloud and CloudKit hosts. Mac (11 November 2026):
        // publicassets.cdn-apple.com, only that host of the CDN. Mac (5 November–6 December 2026): the two
        // storage hosts outside Apple's domains where it fetched files' contents, whole (see "Storage" at
        // the top of this file).
        ("com.apple.cloudd", ["*.icloud.com", "*.icloud-content.com", "*.apple-cloudkit.com", "*.apple-dns.net",
                              "publicassets.cdn-apple.com",
                              "gcs-us-00003.content-storage-download.googleapis.com",
                              "us-std-00001.s3.dualstack.us-east-1.amazonaws.com"]),
        // Mac (12 November–6 December 2026): configuration.apple.com. iCloud Photos' daemon, seen fetching
        // its configuration. Only that host.
        ("com.apple.cloudphotod", ["configuration.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): gateway.icloud.com. iCloud's telemetry. Mac (12 November–6
        // December 2026): metrics.icloud.com. Only those hosts.
        ("com.apple.cloudtelemetryd", ["gateway.icloud.com", "metrics.icloud.com"]),
        // known: App Store purchases. Apple: App Store hosts.
        ("com.apple.commerce", ["*.apple.com", "*.mzstatic.com"]),
        // Mac: www.apple.com. Only that host.
        ("com.apple.controlcenter", ["www.apple.com"]),
        // Mac (0.3.0 runs): amp-api.apps.apple.com, bag.itunes.apple.com. App categories, which Screen Time
        // uses. Mac (12 November–6 December 2026): s.mzstatic.com.
        ("com.apple.ctcategories.service", ["*.apple.com", "s.mzstatic.com"]),
        // Mac: p404-caldav.icloud.com. iCloud calendars and contacts only: dataaccessd also syncs any
        // other account the user adds (the Mac showed calendar.google.com), which needs a rule.
        ("com.apple.dataaccess.dataaccessd", ["*.icloud.com", "*.apple-dns.net"]),
        // Mac (12 November–6 December 2026): register.appattest.apple.com. App Attest and DeviceCheck. Only
        // that host.
        ("com.apple.devicecheckd", ["register.appattest.apple.com"]),
        // Mac (12 November–6 December 2026): setup.icloud.com. Family Sharing. Only that host.
        ("com.apple.familycircled", ["setup.icloud.com"]),
        // Mac (0.3 runs, 3–4 November 2026): p404-fmipmobile.icloud.com. The Find My app.
        ("com.apple.findmy", ["*.icloud.com"]),
        // Mac (0.3 runs, 3–4 November 2026): gateway.icloud.com. Find My's location agent. Mac (12
        // November–6 December 2026): p404-fmfmobile.icloud.com, a host of the account's partition, so the
        // entry takes icloud.com.
        ("com.apple.findmy.findmylocateagent", ["*.icloud.com"]),
        // Mac (12 November–6 December 2026): fp-assets.cdn-apple.com,
        // silverbullet-external.itunes.apple.com. The assets of FairPlay, Apple's content protection. Only
        // those hosts.
        ("com.apple.fpassetmanagerd", ["fp-assets.cdn-apple.com", "silverbullet-external.itunes.apple.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com, and friend, init, profile and static
        // under gc.apple.com. Game Center, which gets its domain.
        ("com.apple.gamed", ["bag.itunes.apple.com", "*.gc.apple.com"]),
        // Mac: gsp57-ssl-background.ls.apple.com, and background-weighted.ls4-apple.com.akadns.net, a
        // CNAME target in Apple's zone at Akamai. Maps and location services.
        ("com.apple.geod", ["*.apple.com", "*.ls4-apple.com.akadns.net"]),
        // Mac (0.3 runs, 3–4 November 2026): cds.apple.com. Help's content. Mac (12 November–6 December
        // 2026): help.apple.com, ipcdn.apple.com. Only those hosts.
        ("com.apple.helpd", ["cds.apple.com", "help.apple.com", "ipcdn.apple.com"]),
        // Mac (12 November–6 December 2026): configuration.apple.com. The Home app's daemon, seen fetching
        // its configuration. Only that host.
        ("com.apple.homed", ["configuration.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): setup.icloud.com, p404-quota.icloud.com. iCloud
        // settings and storage.
        ("com.apple.iCloudHelper", ["*.icloud.com"]),
        // Mac (12 November–6 December 2026): p404-acsegateway.icloud.com, setup.icloud.com. iCloud's
        // notices about the account and its storage.
        ("com.apple.iCloudNotificationAgent", ["*.icloud.com"]),
        // Mac (12 November–6 December 2026): p404-fmip.icloud.com. Find My Mac.
        ("com.apple.icloud.findmydeviced", ["*.icloud.com"]),
        // Mac (0.3 runs, 3–4 November 2026): gateway.icloud.com, p404-fmipmobile.icloud.com. Find
        // My's network of devices.
        ("com.apple.icloud.searchpartyuseragent", ["*.icloud.com"]),
        // Mac (12 November–6 December 2026): setup.icloud.com. An iCloud daemon (/usr/libexec/icloudwebd).
        // Only that host.
        ("com.apple.icloudwebd", ["setup.icloud.com"]),
        // known: iMessage and FaceTime identities (*.ess.apple.com).
        ("com.apple.identityservicesd", ["*.apple.com", "*.icloud.com"]),
        // Mac (12 November–6 December 2026): swscan.apple.com, the software update catalog. Migration
        // Assistant's daemon. Only that host.
        ("com.apple.installandsetup.systemmigrationd", ["swscan.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com. iCloud Music Library. Mac (12 November–6
        // December 2026): fpinit, musicstatus, radio and sf-api-token-service under itunes.apple.com, so
        // the entry takes the iTunes Store's domain as AMPLibraryAgent's does; and amp-api.music.apple.com,
        // apps.mzstatic.com, s.mzstatic.com.
        ("com.apple.itunescloudd", ["*.itunes.apple.com", "amp-api.music.apple.com", "apps.mzstatic.com",
                                    "s.mzstatic.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com. Apple Media Services assets. Mac (12
        // November–6 December 2026): apps.mzstatic.com, sb.music.apple.com. Only those hosts.
        ("com.apple.jetpackassetd", ["bag.itunes.apple.com", "apps.mzstatic.com", "sb.music.apple.com"]),
        // Mac (12 November–6 December 2026): configuration.apple.com. Siri's knowledge agent, seen fetching
        // its configuration. Only that host.
        ("com.apple.knowledge-agent", ["configuration.apple.com"]),
        // known: Wi-Fi location, which also sets the time zone (gs-loc.apple.com).
        ("com.apple.locationd", ["*.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com. Managed app distribution. Only
        // that host.
        ("com.apple.managedappdistributionagent", ["bag.itunes.apple.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com. Managed app distribution's daemon, as
        // its agent below. Only that host.
        ("com.apple.managedappdistributiond", ["bag.itunes.apple.com"]),
        // Mac (12 November–6 December 2026): p116-sharedstreams.icloud.com. Shared Albums.
        ("com.apple.mediastream.mstreamd", ["*.icloud.com"]),
        // Mac (12 November–6 December 2026): xp.apple.com. An updater of Software Update
        // (/usr/libexec/NRDUpdated). Only that host.
        ("com.apple.mobile.NRDUpdated", ["xp.apple.com"]),
        // Mac (12 November–6 December 2026): xp.apple.com. The other Software Update daemon
        // (MobileSoftwareUpdate.framework). Only that host.
        ("com.apple.mobile.softwareupdated", ["xp.apple.com"]),
        // Mac (12 November–6 December 2026): humb.apple.com. Activation of the device. Only that host.
        ("com.apple.mobileactivationd", ["humb.apple.com"]),
        // Mac: gdmf.apple.com, xp.apple.com. Apple: software update hosts.
        ("com.apple.mobileassetd", ["*.apple.com", "*.cdn-apple.com", "*.aaplimg.com"]),
        // Mac (12 November–6 December 2026): cdsassets.apple.com, sse-ws-p189.apple.com. New Device
        // Outreach, the notices about a device's coverage. Only those hosts: the second looks numbered by
        // account, and another number is asked about.
        ("com.apple.ndoagent", ["cdsassets.apple.com", "sse-ws-p189.apple.com"]),
        // Mac: mask-api.icloud.com, iCloud Private Relay's configuration. Mac (12 November–6 December
        // 2026): gateway.icloud.com, tether.edge.apple. Only those hosts.
        ("com.apple.networkserviceproxy", ["mask-api.icloud.com", "gateway.icloud.com", "tether.edge.apple"]),
        // known (codesign: /usr/sbin/ocspd): legacy revocation checks. Same hosts as trustd.
        ("com.apple.ocspd", certificateHosts),
        // Mac (0.3 runs, 3–4 November 2026): swallow.apple.com. Feedback on Spotlight and Siri
        // suggestions. Only that host.
        ("com.apple.parsec-fbf", ["swallow.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): api.smoot.apple.com. Spotlight and Siri suggestions.
        // Only that host.
        ("com.apple.parsecd", ["api.smoot.apple.com"]),
        // Mac (12 November–6 December 2026): smp-device-content.apple.com. Wallet's daemon. Only that host.
        ("com.apple.passd", ["smp-device-content.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): bag.itunes.apple.com. Photos' analysis. Mac (12 November–6
        // December 2026): gsp36-ssl.ls.apple.com, gsp51-ssl.ls.apple.com, the numbered hosts of Maps'
        // location services (geod's), for the places of photos.
        ("com.apple.photoanalysisd", ["bag.itunes.apple.com", "*.ls.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): gateway-oblivious.apple.com. Private Cloud Compute. It also
        // reaches its two relays, which are not on Apple's domains and were asked about until 1.2.2 (see
        // "Relays" at the top of this file). Only those hosts.
        ("com.apple.privatecloudcomputed", ["gateway-oblivious.apple.com", "apple-relay.fastly-edge.com",
                                            "apple-relay.cloudflare.com"]),
        // Mac (12 November–6 December 2026): configuration.apple.com. Reminders' daemon, seen fetching its
        // configuration; its sync goes through other daemons. Only that host.
        ("com.apple.remindd", ["configuration.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): pancake.apple.com. FaceTime call quality reports. Mac (12
        // November–6 December 2026): metrics.icloud.com. Only those hosts.
        ("com.apple.rtcreportingd", ["pancake.apple.com", "metrics.icloud.com"]),
        // Mac (0.3 runs, 3–4 November 2026): p404-escrowproxy.icloud.com. iCloud Keychain escrow.
        ("com.apple.sbd", ["*.icloud.com"]),
        // Mac (building 0.3.1 in ask mode): timestamp.apple.com on port 80, the timestamp codesign
        // asks for. Without an answer in time the signature has no timestamp. Only that host.
        ("com.apple.security.XPCTimeStampingService", ["timestamp.apple.com"]),
        // Mac (12 November–6 December 2026): aidc.apple.com. The sharing daemon (AirDrop, Handoff). Only
        // that host; its link to nearby devices is not by name.
        ("com.apple.sharingd", ["aidc.apple.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com, gateway-oblivious.apple.com,
        // shazam-events.cdn-apple.com. Shazam's events. It also reaches a relay that is not on Apple's
        // domain (see "Relays" at the top of this file). Only those hosts.
        ("com.apple.shazameventsd", ["bag.itunes.apple.com", "gateway-oblivious.apple.com",
                                     "shazam-events.cdn-apple.com", "apple-relay.cloudflare.com"]),
        // Mac (12 November–6 December 2026): p404-fmipmobile.icloud.com. Siri's knowledge daemon.
        ("com.apple.siriknowledged", ["*.icloud.com"]),
        // Mac: swscan.apple.com, xp.apple.com. Apple: software update hosts.
        ("com.apple.softwareupdated", ["*.apple.com", "*.cdn-apple.com", "*.aaplimg.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com, gateway.icloud.com. The Stocks app. Only
        // those hosts.
        ("com.apple.stocks", ["bag.itunes.apple.com", "gateway.icloud.com"]),
        // Mac (12 November–6 December 2026): bag.itunes.apple.com, sandbox.itunes.apple.com. StoreKit, for
        // purchases inside apps. Only those hosts.
        ("com.apple.storekitagent", ["bag.itunes.apple.com", "sandbox.itunes.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): www.apple.com. Only that host.
        ("com.apple.studentd", ["www.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): app-site-association.cdn-apple.com. Associated domains,
        // through Apple's CDN. Only that host: a fetch from an app's own domain is asked about.
        ("com.apple.swcd", ["app-site-association.cdn-apple.com"]),
        // Mac (12 November–6 December 2026): kttcc-prod.ess.apple.com. A transparency daemon beside
        // transparencyd (/usr/libexec/swtransparencyd). Only that host.
        ("com.apple.swtransparencyd", ["kttcc-prod.ess.apple.com"]),
        // Mac: api.apple-cloudkit.com, Gatekeeper's notarization ticket lookup.
        ("com.apple.syspolicyd", ["*.apple-cloudkit.com"]),
        // Mac (0.3 runs, 3–4 November 2026): gsa.apple.com. Apple Account in System Settings. Mac (12
        // November–6 December 2026): p404-acsegateway.icloud.com, a host of the account's partition, so the
        // entry also takes icloud.com.
        ("com.apple.systempreferences.AppleIDSettings", ["gsa.apple.com", "*.icloud.com"]),
        // known: network time from time.apple.com, which points into aaplimg.com.
        ("com.apple.timed", ["*.apple.com", "*.aaplimg.com"]),
        // Mac (build 4 run): ipcdn.apple.com. The Tips app's content.
        ("com.apple.tipsd", ["*.apple.com"]),
        // Mac (12 November–6 December 2026): sequoia.cdn-apple.com. Translation. Only that host.
        ("com.apple.translationd", ["sequoia.cdn-apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): kt-prod.ess.apple.com. Key transparency for iMessage and
        // FaceTime. Mac (12 November–6 December 2026): init-kt.apple.com. Only those hosts.
        ("com.apple.transparencyd", ["kt-prod.ess.apple.com", "init-kt.apple.com"]),
        // Apple: certificate validation. See the comment at the top of this file.
        ("com.apple.trustd", certificateHosts),
        // Mac (12 November–6 December 2026): chickadee.smoot.apple.com. An upload worker for Safari's
        // search suggestions, an extension of its own and not Safari. Only that host.
        ("com.apple.unilog.SafariSearchUploadWorker", ["chickadee.smoot.apple.com"]),
        // Mac (0.3 runs, 3–4 November 2026): configuration.apple.com, sylvan.apple.com. Aerial
        // wallpapers. Only those hosts.
        ("com.apple.wallpaper.extension.aerials", ["configuration.apple.com", "sylvan.apple.com"]),
        // Mac (12 November–6 December 2026): tether.edge.apple, weather-edge.apple.com. Weather. Only those
        // hosts.
        ("com.apple.weatherd", ["tether.edge.apple", "weather-edge.apple.com"]),
        // Mac (12 November–6 December 2026): wps.apple.com. The daemon of WebPrivacy.framework. Only that
        // host.
        ("com.apple.webprivacyd", ["wps.apple.com"]),
    ]

    /// The patterns of each entry, by signing identifier.
    static let table: [String: [DomainPattern]] = Dictionary(
        entries.map { ($0.signingID, $0.hosts.compactMap(DomainPattern.init)) },
        uniquingKeysWith: { first, _ in first })

    /// Whether the table has an entry for this code at all. Apple platform code only.
    public static func covers(_ identity: SigningIdentity) -> Bool {
        identity.teamID == nil && table[identity.signingID] != nil
    }

    /// Whether this Apple service may reach this host. `host` must already be normalized; the
    /// caller still checks the flow's address against it.
    public static func allows(_ identity: SigningIdentity, host: String) -> Bool {
        guard identity.teamID == nil, let patterns = table[identity.signingID] else { return false }
        return patterns.contains { $0.matches(host) }
    }

    // MARK: - The owner's other devices

    /// Apple's daemons that talk to the owner's other devices over the link between them, at a
    /// link-local IPv6 address (fe80::/10) and with no host name: identityservicesd, the identity
    /// service that carries iMessage, FaceTime and Continuity's messages between one account's
    /// devices; rapportd, the connection between nearby devices of one account; and
    /// universalcontrol, one keyboard and pointer across them. In ask and block-all their flows to
    /// such an address pass with no rule (`FilterPolicy`, `apple_service;link_local`): TCP or UDP,
    /// on any port, with or without a host name. Nothing can be looked up for such a flow, so
    /// nothing is: the address is the destination, as for an address entry of a rule.
    ///
    /// Mac: the event log from 12 November to 6 December 2026, in ask mode. identityservicesd
    /// reached a link-local address on port 1024 757 times: the agent denied it 301 times, 451
    /// timed out, most of them with the Mac asleep, and 5 were approved. rapportd did about 40
    /// times and universalcontrol about 48, on ephemeral ports, mostly approved. It is the link
    /// to the owner's iPhone and to nearby devices (Continuity), and while it was dropped whatever
    /// needs the iPhone did not work. An agent has nothing to judge such a connection by: no
    /// host name, and an address that only says "a device on some link of this Mac". Up to 1.2.1
    /// whether it should pass was not decided (docs/plan.md, "A loop of dropped connections").
    ///
    /// What it covers is wider than the iPhone's link: macOS gives a flow's link-local destination
    /// no interface (`IPAddress.destination`), so the filter cannot tell that link from another,
    /// and each of the three reaches any host on any link the Mac is on, such as another machine
    /// on the same Wi-Fi. Only fe80::/10: a link-local address goes through no router. Their
    /// connections to any other address are decided as before, the table's hosts for
    /// identityservicesd included. No other code is here, and none that runs commands or fetches
    /// URLs for someone else may be (ApplePeersTests checks it).
    static let peers: Set<String> = [
        "com.apple.identityservicesd", "com.apple.rapportd", "com.apple.universalcontrol",
    ]

    /// Whether this code is one of `peers`. Apple platform code only: the same identifier with a
    /// Team ID is someone else's.
    public static func reachesPeers(_ identity: SigningIdentity) -> Bool {
        identity.teamID == nil && peers.contains(identity.signingID)
    }
}
