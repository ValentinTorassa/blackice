import Foundation
import Testing
@testable import BlackiceCore

// Remembered denials: each denial of the same app and host lasts longer (DenialLadder), and none
// runs out while the Mac sleeps. Strings stand in for paused flows, and both clocks are passed in
// by hand: `now`, which counts sleep, and `awake`, which does not.

/// While the Mac is awake the two clocks advance together. The tests written before the denials
/// had a clock of their own pass one time, which is then both.
extension AskState {
    mutating func answer(_ request: AnswerRequest, now: TimeInterval, installed: UInt64? = nil) -> Outcome {
        answer(request, now: now, awake: now, installed: installed)
    }

    mutating func expire(now: TimeInterval) -> (released: [Release<Flow>], timedOut: [String]) {
        expire(now: now, awake: now)
    }
}

private let tool = AppIdentity.signed(SigningIdentity(signingID: "com.example.tool", teamID: "ABCDE12345"))
private let build = AppIdentity.cdhash(testCDHash)
private let key = ApprovalKey(identity: tool, host: "example.com")

private func deny(_ identity: AppIdentity = tool, host: String = "example.com", script: String? = nil) -> AnswerRequest {
    AnswerRequest(kind: .deny, app: identity, host: host, seconds: nil, token: nil, script: script)
}

private func approve(_ identity: AppIdentity = tool, host: String = "example.com", seconds: Int = 600,
                     script: String? = nil) -> AnswerRequest {
    AnswerRequest(kind: .approve, app: identity, host: host, seconds: seconds, token: nil, script: script)
}

/// What a denial's reply says of how long it lasts: "10m" in "Denied … → example.com for 10m;
/// nothing was waiting", and in "… for 10m, removing its approval; …".
private func lasts(_ outcome: AskState<String>.Outcome) -> String? {
    guard let start = outcome.reply.message.range(of: " for ") else { return nil }
    return String(outcome.reply.message[start.upperBound...].prefix { $0 != ";" && $0 != "," })
}

struct DenialLadderTests {
    @Test func theStepsAreTenMinutesToADay() {
        #expect(AskState<String>.denialSteps == [600, 3_600, 21_600, 86_400])
        #expect(AskState<String>.rememberedDenialSeconds == 600)
        // No denial outlasts the longest approval, and the table that holds both takes it whole.
        #expect(AskState<String>.denialSteps.last == ApprovalTable.maximumSeconds)
        #expect(AskState<String>.denialSteps == AskState<String>.denialSteps.sorted())
    }

    @Test func eachDenialOfAPairLastsLonger() {
        var ask = AskState<String>()
        var awake: TimeInterval = 100
        let steps: [(seconds: TimeInterval, words: String)] = [
            (600, "10m"), (3_600, "1h"), (21_600, "6h"), (86_400, "24h"), (86_400, "24h"), (86_400, "24h"),
        ]
        for step in steps {
            // The other clock is somewhere else altogether, and no denial reads it.
            let outcome = ask.answer(deny(), now: 9_000_000 + awake * 3, awake: awake)
            #expect(outcome.reply.reason == "denied" && lasts(outcome) == step.words, "\(step.words)")
            #expect(outcome.reply.message.hasPrefix("Denied com.example.tool (ABCDE12345) → example.com for \(step.words);"))
            #expect(ask.denials.covers(key, now: awake + step.seconds - 1), "\(step.words)")
            #expect(!ask.denials.covers(key, now: awake + step.seconds), "\(step.words)")
            #expect(ask.denials.count == 1 && ask.ladder.count == 1)
            // Asked about again a minute after the denial ended, and denied again.
            awake += step.seconds + 60
            _ = ask.expire(now: 9_000_000 + awake * 3, awake: awake)
            #expect(ask.denials.count == 0 && ask.ladder.count == 1, "\(step.words)")
        }
    }

    @Test func aDenialWhileOneRunsTakesTheNextStep() {
        var ask = AskState<String>()
        #expect(lasts(ask.answer(deny(), now: 0, awake: 0)) == "10m")
        // A person denies it again five minutes in: an hour from then.
        #expect(lasts(ask.answer(deny(), now: 300, awake: 300)) == "1h")
        #expect(ask.denials.covers(key, now: 3_899) && !ask.denials.covers(key, now: 3_900))
        #expect(ask.denials.count == 1)
    }

    @Test func onlyThatAppAndThatHostClimb() {
        var ask = AskState<String>()
        _ = ask.answer(deny(), now: 0, awake: 0)
        #expect(lasts(ask.answer(deny(), now: 700, awake: 700)) == "1h")
        #expect(lasts(ask.answer(deny(host: "other.example.com"), now: 700, awake: 700)) == "10m")
        #expect(lasts(ask.answer(deny(build), now: 700, awake: 700)) == "10m")
        #expect(ask.ladder.count == 3)
    }

    @Test func anApprovalStartsThePairOver() {
        var ask = AskState<String>()
        _ = ask.answer(deny(), now: 0, awake: 0)
        #expect(lasts(ask.answer(deny(), now: 700, awake: 700)) == "1h")
        // Approved while the denial runs: the denial goes, and its step with it.
        let approved = ask.answer(approve(seconds: 60), now: 800, awake: 800)
        #expect(approved.reply.message.contains("replacing its denial"))
        #expect(ask.denials.count == 0 && ask.ladder.count == 0)
        #expect(lasts(ask.answer(deny(), now: 900, awake: 900)) == "10m")
        // Approved once the denial has ended: its step is forgotten all the same.
        #expect(lasts(ask.answer(deny(), now: 1_600, awake: 1_600)) == "1h")
        _ = ask.expire(now: 6_000, awake: 6_000)
        let later = ask.answer(approve(seconds: 60), now: 6_000, awake: 6_000)
        #expect(!later.reply.message.contains("replacing its denial") && ask.ladder.count == 0)
        #expect(lasts(ask.answer(deny(), now: 6_100, awake: 6_100)) == "10m")
        // Another pair's approval changes nothing here.
        _ = ask.answer(approve(host: "other.example.com"), now: 6_200, awake: 6_200)
        #expect(lasts(ask.answer(deny(), now: 6_800, awake: 6_800)) == "1h")
    }

    @Test func aDayAwakeWithNoDenialStartsOver() {
        // The denial ends at 600. One second short of a day after that, the next is the second.
        var ask = AskState<String>()
        _ = ask.answer(deny(), now: 0, awake: 0)
        _ = ask.expire(now: 600 + 86_399, awake: 600 + 86_399)
        #expect(ask.denials.count == 0 && ask.ladder.count == 1)
        #expect(lasts(ask.answer(deny(), now: 600 + 86_399, awake: 600 + 86_399)) == "1h")
        // A day after it ended, the pair is forgotten, and its next denial is a first one.
        var rested = AskState<String>()
        _ = rested.answer(deny(), now: 0, awake: 0)
        _ = rested.expire(now: 600 + 86_400, awake: 600 + 86_400)
        #expect(rested.ladder.count == 0)
        #expect(lasts(rested.answer(deny(), now: 600 + 86_400, awake: 600 + 86_400)) == "10m")
        // Counted from when the denial ended, not from when it was given: a day of 24 hours
        // denied, then most of a day more.
        var long = AskState<String>()
        var awake: TimeInterval = 0
        for seconds in [600.0, 3_600, 21_600] {
            _ = long.answer(deny(), now: awake, awake: awake)
            awake += seconds + 1
        }
        #expect(lasts(long.answer(deny(), now: awake, awake: awake)) == "24h")
        awake += 86_400 + 80_000
        _ = long.expire(now: awake, awake: awake)
        #expect(lasts(long.answer(deny(), now: awake, awake: awake)) == "24h")
    }

    @Test func aConfigurationChangeStartsEveryPairOver() {
        var ask = AskState<String>()
        _ = ask.answer(deny(), now: 0, awake: 0)
        _ = ask.answer(deny(), now: 700, awake: 700)
        _ = ask.answer(deny(host: "other.example.com"), now: 700, awake: 700)
        #expect(ask.denials.count == 2 && ask.ladder.count == 2)
        _ = ask.endAll()
        #expect(ask.denials.count == 0 && ask.ladder.count == 0)
        #expect(lasts(ask.answer(deny(), now: 800, awake: 800)) == "10m")
    }

    @Test func aDenialDoesNotEndWhileTheMacSleeps() {
        var ask = AskState<String>()
        let approved = ApprovalKey(identity: tool, host: "api.example.com")
        // Both given at the same moment: 1,000 s on the clock that counts sleep, 50 s awake.
        _ = ask.answer(approve(host: "api.example.com", seconds: 600), now: 1_000, awake: 50)
        _ = ask.answer(deny(), now: 1_000, awake: 50)
        #expect(ask.approvals.covers(approved, now: 1_001) && ask.denials.covers(key, now: 51))
        // Eight hours asleep, with five seconds awake in them.
        _ = ask.expire(now: 1_000 + 28_800, awake: 55)
        #expect(!ask.approvals.covers(approved, now: 1_000 + 28_800) && ask.approvals.count == 0)
        #expect(ask.denials.covers(key, now: 55) && ask.denials.count == 1)
        #expect(ask.denials.summaries(now: 55).map(\.secondsLeft) == [595])
        // Ten minutes awake end it, whatever the other clock says.
        _ = ask.expire(now: 1_000 + 28_800 + 10, awake: 649)
        #expect(ask.denials.covers(key, now: 649))
        _ = ask.expire(now: 1_000 + 28_800 + 11, awake: 650)
        #expect(ask.denials.count == 0)
        // A day asleep is no day awake: the next denial is still the pair's second.
        #expect(lasts(ask.answer(deny(), now: 1_000 + 200_000, awake: 700)) == "1h")
    }

    @Test func theSummariesShowTheTimeAwakeLeft() {
        var ask = AskState<String>()
        _ = ask.answer(deny(), now: 5_000, awake: 100)
        #expect(ask.denials.summaries(now: 160) == [ApprovalSummary(app: AppReference(tool), host: "example.com", secondsLeft: 540)])
        _ = ask.expire(now: 9_000, awake: 800)
        _ = ask.answer(deny(), now: 9_000, awake: 800)
        _ = ask.answer(deny(build, host: "pypi.org", script: "/tmp/upload.py"), now: 9_000, awake: 800)
        let summaries = ask.denials.summaries(now: 860)
        #expect(summaries.map(\.host) == ["example.com", "pypi.org"])
        #expect(summaries.map(\.secondsLeft) == [3_540, 540])
        #expect(summaries.map(\.script) == [nil, "/tmp/upload.py"])
        // Every one of them is what `pending` takes: at most a day left.
        #expect(summaries.allSatisfy { $0.isValid })
        var longest = AskState<String>()
        var awake: TimeInterval = 0
        for seconds in [600.0, 3_600, 21_600] {
            _ = longest.answer(deny(), now: awake, awake: awake)
            awake += seconds + 1
        }
        _ = longest.answer(deny(), now: awake, awake: awake)
        let day = longest.denials.summaries(now: awake)
        #expect(day.map(\.secondsLeft) == [86_400] && day.allSatisfy { $0.isValid })
    }

    @Test func noAnswerClimbsNothing() {
        var ask = AskState<String>()
        // A refused answer remembers nothing, and so does an event that times out.
        let refused = ask.answer(AnswerRequest(kind: .deny, app: tool, host: "example.com", seconds: nil, token: "no-such-token"),
                                 now: 1, awake: 1)
        #expect(refused.reply.status == .refused && ask.denials.count == 0 && ask.ladder.count == 0)
        _ = ask.expire(now: 100, awake: 100)
        #expect(lasts(ask.answer(deny(), now: 101, awake: 101)) == "10m")
    }
}

struct DenialLadderScriptTests {
    private static let aws = "/opt/homebrew/bin/aws"
    private static let upload = "/tmp/upload.py"

    private func covered(_ ask: AskState<String>, _ script: String?, awake: TimeInterval) -> Bool {
        ask.denials.covers(build, host: "sts.amazonaws.com", scope: .script(script), now: awake)
    }

    private func deny(_ script: String?) -> AnswerRequest {
        AnswerRequest(kind: .deny, app: build, host: "sts.amazonaws.com", seconds: nil, token: nil, script: script)
    }

    @Test func eachScriptClimbsItsOwnSteps() {
        var ask = AskState<String>()
        _ = ask.answer(deny(Self.aws), now: 0, awake: 0)
        #expect(lasts(ask.answer(deny(Self.aws), now: 700, awake: 700)) == "1h")
        #expect(lasts(ask.answer(deny(Self.upload), now: 700, awake: 700)) == "10m")
        // A denial of every script is a pair of its own.
        #expect(lasts(ask.answer(deny(nil), now: 700, awake: 700)) == "10m")
    }

    @Test func aDenialOfEveryScriptTakesThePlaceOfThoseThatEndNoLater() {
        var ask = AskState<String>()
        // One script on its third denial, six hours; another on its first.
        _ = ask.answer(deny(Self.aws), now: 0, awake: 0)
        _ = ask.answer(deny(Self.aws), now: 700, awake: 700)
        _ = ask.answer(deny(Self.aws), now: 5_000, awake: 5_000)
        _ = ask.answer(deny(Self.upload), now: 5_000, awake: 5_000)
        #expect(ask.denials.count == 2)
        // A person denies every script, for ten minutes: the other script's ten minutes go with
        // it, as before, and the six hours stay.
        #expect(lasts(ask.answer(deny(nil), now: 5_100, awake: 5_100)) == "10m")
        #expect(ask.denials.count == 2)
        #expect(covered(ask, Self.aws, awake: 5_200) && covered(ask, Self.upload, awake: 5_200))
        // Once the ten minutes are over, the script denied again and again is still not asked about.
        _ = ask.expire(now: 5_800, awake: 5_800)
        #expect(covered(ask, Self.aws, awake: 5_800) && !covered(ask, Self.upload, awake: 5_800))
        #expect(covered(ask, Self.aws, awake: 26_599) && !covered(ask, Self.aws, awake: 26_600))
    }

    @Test func anApprovalOfEveryScriptStartsEachOver() {
        var ask = AskState<String>()
        _ = ask.answer(deny(Self.aws), now: 0, awake: 0)
        _ = ask.answer(deny(Self.aws), now: 700, awake: 700)
        _ = ask.answer(deny(Self.upload), now: 700, awake: 700)
        #expect(ask.ladder.count == 2)
        // A person's approval with no script takes back each script's denial, and its step.
        let all = AnswerRequest(kind: .approve, app: build, host: "sts.amazonaws.com", seconds: 60, token: nil)
        #expect(ask.answer(all, now: 800, awake: 800).reply.message.contains("replacing its denial"))
        #expect(ask.denials.count == 0 && ask.ladder.count == 0)
        #expect(lasts(ask.answer(deny(Self.aws), now: 900, awake: 900)) == "10m")
    }

    @Test func anApprovalOfOneScriptLeavesTheOthersSteps() {
        var ask = AskState<String>()
        _ = ask.answer(deny(Self.aws), now: 0, awake: 0)
        _ = ask.answer(deny(Self.upload), now: 0, awake: 0)
        let one = AnswerRequest(kind: .approve, app: build, host: "sts.amazonaws.com", seconds: 60, token: nil, script: Self.aws)
        _ = ask.answer(one, now: 100, awake: 100)
        #expect(!covered(ask, Self.aws, awake: 101) && covered(ask, Self.upload, awake: 101))
        #expect(ask.ladder.count == 1)
        #expect(lasts(ask.answer(deny(Self.upload), now: 700, awake: 700)) == "1h")
        #expect(lasts(ask.answer(deny(Self.aws), now: 700, awake: 700)) == "10m")
    }
}

struct DenialLadderTableTests {
    @Test func theStepFollowsTheLastDenial() {
        var ladder = DenialLadder()
        #expect(ladder.step(for: key, awake: 0) == 0)
        ladder.record(key, step: 0, ends: 600, awake: 0)
        #expect(ladder.step(for: key, awake: 1) == 1)
        #expect(ladder.step(for: key, awake: 600 + 86_399) == 1 && ladder.step(for: key, awake: 600 + 86_400) == 0)
        ladder.record(key, step: 3, ends: 100_000, awake: 13_600)
        #expect(ladder.step(for: key, awake: 100_001) == 3)
        // A step out of range is kept within the steps.
        ladder.record(key, step: 9, ends: 200_000, awake: 113_600)
        #expect(ladder.step(for: key, awake: 200_001) == 3)
        ladder.forget(coveredBy: key)
        #expect(ladder.count == 0 && ladder.step(for: key, awake: 200_001) == 0)
    }

    @Test func itKeepsAtMostItsEntriesAndDropsTheOldest() {
        var ladder = DenialLadder()
        for index in 0..<DenialLadder.maximumEntries {
            ladder.record(ApprovalKey(identity: tool, host: "host\(index).example.com"), step: 0, ends: TimeInterval(1_000 + index),
                          awake: 0)
        }
        #expect(ladder.count == DenialLadder.maximumEntries)
        // A key it already has takes no new place.
        ladder.record(ApprovalKey(identity: tool, host: "host5.example.com"), step: 1, ends: 9_000, awake: 10)
        #expect(ladder.count == DenialLadder.maximumEntries)
        // A new one takes the place of the pair whose denial ended longest ago.
        ladder.record(key, step: 0, ends: 5_000, awake: 10)
        #expect(ladder.count == DenialLadder.maximumEntries)
        #expect(ladder.step(for: ApprovalKey(identity: tool, host: "host0.example.com"), awake: 10) == 0)
        #expect(ladder.step(for: ApprovalKey(identity: tool, host: "host1.example.com"), awake: 10) == 1)
        #expect(ladder.step(for: key, awake: 10) == 1)
        // Those a day past their end go before any is pushed out: all but the two recorded last.
        ladder.record(ApprovalKey(identity: build, host: "example.org"), step: 0, ends: 99_000, awake: 2_100 + 86_400)
        #expect(ladder.count == 3)
        #expect(ladder.step(for: ApprovalKey(identity: tool, host: "host5.example.com"), awake: 2_100 + 86_400) == 2)
        ladder.removeAll()
        #expect(ladder.count == 0)
    }

    /// The denials' clock stops while the Mac sleeps: it is the system uptime, and since boot the
    /// clock that counts sleep is never behind it.
    @Test func theDenialsClockDoesNotCountSleep() {
        let first = awakeSeconds()
        #expect(abs(first - ProcessInfo.processInfo.systemUptime) < 1)
        #expect(awakeSeconds() >= first)
        #expect(continuousSeconds() >= first - 1)
    }
}
