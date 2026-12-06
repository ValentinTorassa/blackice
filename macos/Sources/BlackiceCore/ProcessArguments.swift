import Darwin
import Foundation

// The script an interpreter runs, for its events (docs/plan.md, "Developer tools in an interpreter").
//
// For python, node and the other interpreters (Interpreters), the program that connects is the
// interpreter: uv's python3.14 for every uv tool, Homebrew's node for every npm CLI, so the event
// alone cannot tell mailctl from any other script. The script its command line names can, for the
// agent and the owner's notes. Any program can start an interpreter with any script name, so the
// script is shown and never trusted: no rule names it, and an answer for it only narrows what the
// answer covers (ScriptScope). Only the script is taken, never the other arguments, which can hold
// tokens. A process that wrote a title over its arguments has no script left to read: the first
// words of its title are shown in the script's place, and trusted as little.
//
// An interpreter that is given no script file has none to name, and its arguments are then the
// program's own: code after `-c` or `-e`, also inside a group of letters (`bash -lc`,
// `python3 -uc`, `node -pe`, `perl -ne`), and a script read from standard input (`python3 - ARG`,
// `sh -s ARG`). Up to 1.2.1 only an option written alone was told apart, so the code of a group
// and the first argument after a lone `-` were taken for the script. On the Mac on 30 November and
// 4 December 2026 a python that read its script from standard input had its first argument in 12
// events as the script: a date in eight and a JSON document in four, which went to the agent and
// into the event log, and the agent denied them, since that was not the script the owner's notes
// name. The same read took any path after the `-` for the script (`python3 - /usr/local/bin/tool`).
public enum ProcessArguments {
    /// What an interpreter's command line names.
    public struct Named: Equatable, Sendable {
        /// The script: its path (absolute when the process's folder is known), or `-m module` for
        /// `python -m`. nil when the command line names none (`python3 -c ...`, a bare REPL).
        public var script: String?
        /// The title the process wrote over its arguments (`title`); the script is then nil.
        public var title: String?

        public init(script: String? = nil, title: String? = nil) {
            self.script = script
            self.title = title
        }
    }

    /// What the command line of the interpreter that `auditToken` names says. Neither when it
    /// cannot be read or the process is gone. The token is checked again after the read: a PID
    /// used again by another process has a new pidversion.
    public static func named(auditToken: Data) -> Named {
        guard auditToken.count == MemoryLayout<audit_token_t>.size else { return Named() }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { auditToken.copyBytes(to: $0) }
        let pid = pid_t(bitPattern: token.val.5)
        guard let arguments = arguments(pid: pid) else { return Named() }
        var named = Named(title: title(arguments))
        if let found = script(arguments) {
            let folder = found.hasPrefix("/") || found.hasPrefix("-m ") ? nil : currentFolder(pid: pid)
            let text = folder.map { ($0 as NSString).appendingPathComponent(found) } ?? found
            named.script = validPath(text) ? text : nil
        }
        // Still the same process: proc_pidpath_audittoken fails once the pidversion changed.
        guard CodeIdentity.kernelPath(auditToken: auditToken) != nil else { return Named() }
        return named
    }

    /// The command line of `pid`, from KERN_PROCARGS2: argc, the executable's path, padding, then
    /// argv. nil when it cannot be read.
    static func arguments(pid: pid_t) -> [String]? {
        var name: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&name, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&name, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        return parseArguments(Array(buffer.prefix(size)))
    }

    /// KERN_PROCARGS2's bytes to argv.
    static func parseArguments(_ bytes: [UInt8]) -> [String]? {
        guard bytes.count > 4 else { return nil }
        let count = Int(Int32(littleEndian: bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }))
        guard count > 0, count < 4096 else { return nil }
        var index = 4
        // The executable's path, then the NULs that pad it.
        while index < bytes.count, bytes[index] != 0 { index += 1 }
        while index < bytes.count, bytes[index] == 0 { index += 1 }
        var arguments: [String] = []
        while arguments.count < count, index < bytes.count {
            let start = index
            while index < bytes.count, bytes[index] != 0 { index += 1 }
            arguments.append(String(decoding: bytes[start..<index], as: UTF8.self))
            index += 1
        }
        return arguments.count == count ? arguments : nil
    }

    /// Whether the process wrote a title over its arguments. node does it for npm (`process.title`,
    /// through libuv), perl for `$0 = ...`, setproctitle for others: the title goes where argv[0]
    /// began and the bytes left of the old arguments are set to NUL, or to spaces by perl, so the
    /// argument after it reads as empty or as spaces. What the process was started with is gone.
    static func rewritten(_ arguments: [String]) -> Bool {
        arguments.count >= 2 && blank(arguments[1])
    }

    private static func blank(_ argument: String) -> Bool { argument.utf8.allSatisfy { $0 == 0x20 } }

    /// The words of a title that an event shows: two, and a third after one of
    /// `commandsWithAName`.
    static let titleWords = 2
    /// npm's commands (pnpm's and yarn's too) whose next word names a script of the package or a
    /// package: `npm run build`, `npm exec vercel`. After any other, the next word is an argument
    /// like the rest: npm 11.20.0 titles `npm start -- sk-secret` as `npm start sk-secret`.
    static let commandsWithAName: Set<Substring> = ["run", "run-script", "exec"]

    /// The title of a process that wrote one over its arguments: its first words (`titleWords`),
    /// none from the first that is an option (`-`), an assignment (`=`) or a URL (`://`) on, cut
    /// to `maximumTitleBytes`. A title is a command line again: npm's is its command and that
    /// command's own arguments (`npm run x --token ...` for `npm run x -- --token ...`), which
    /// can hold a token as any arguments can, and an event goes to the agent and into the log. The
    /// first words say which tool it is. The words are the ones a terminal draws: white space of
    /// any kind and the code points that draw as a blank end a word (`endsWord`), so a no-break
    /// space does not make one word of a sentence, and the code points that draw nothing
    /// (`isNotDrawn`: joiners, zero-width spaces, direction marks, variation selectors) are left
    /// out, with any mark before a word's first letter, so none of them hides a `-` or breaks a
    /// `://`. All of it is read by code point and by byte, never by character: a space that
    /// follows a prepending letter is one character with it. nil for a command line as it was
    /// started, for a control character among the words shown, and for a title with no word to
    /// show. A process picks its title as it picks its arguments, so it is shown and never
    /// trusted.
    static func title(_ arguments: [String]) -> String? {
        guard rewritten(arguments) else { return nil }
        var words: [String] = []
        for scalars in arguments[0].unicodeScalars.split(whereSeparator: endsWord) {
            var drawn = String.UnicodeScalarView(scalars.filter { !isNotDrawn($0) })
            while let first = drawn.first, isMark(first) { drawn.removeFirst() }
            guard !drawn.isEmpty else { continue }
            let word = String(drawn)
            let limit = words.count == titleWords && commandsWithAName.contains(Substring(words[1])) ? titleWords + 1 : titleWords
            let bytes = Array(word.utf8)
            guard words.count < limit, bytes.first != UInt8(ascii: "-"), !bytes.contains(UInt8(ascii: "=")),
                  !bytes.contains(Array("://".utf8)) else { break }
            words.append(word)
        }
        var title = ""
        var bytes = 0
        for character in words.joined(separator: " ") {
            bytes += character.utf8.count
            guard bytes <= HookEvent.maximumTitleBytes else { break }
            title.append(character)
        }
        while title.unicodeScalars.last == " " { title.unicodeScalars.removeLast() }
        return !title.isEmpty && validTitle(title) ? title : nil
    }

    /// Code points that draw as a blank with a width and are not white space: the Hangul fillers,
    /// the empty Braille pattern and the object replacement character.
    private static let blanks: Set<UInt32> = [0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0xFFFC]

    /// White space of any kind, or one of `blanks`.
    private static func endsWord(_ scalar: Unicode.Scalar) -> Bool {
        scalar.properties.isWhitespace || blanks.contains(scalar.value)
    }

    /// A code point a terminal draws nothing for: a format character or one that is ignored when
    /// there is no glyph for it (a joiner, a zero-width space, a soft hyphen, a direction mark or
    /// override, a variation selector, a combining grapheme joiner).
    private static func isNotDrawn(_ scalar: Unicode.Scalar) -> Bool {
        scalar.properties.isDefaultIgnorableCodePoint || scalar.properties.generalCategory == .format
    }

    /// A combining mark, which is drawn on the letter before it.
    private static func isMark(_ scalar: Unicode.Scalar) -> Bool {
        [.nonspacingMark, .spacingMark, .enclosingMark].contains(scalar.properties.generalCategory)
    }

    /// The script in an interpreter's argv: the first argument that is not an option, after the
    /// options that take a value. nil for code given inline (`-c`, `-e`), for a script read from
    /// standard input (a lone `-`, a shell's `-s`), for none at all, and for a command line the
    /// process wrote over (`rewritten`).
    ///
    /// Options are read as the interpreter reads them (`Family.option`): the letters after one
    /// dash are each an option, and one that takes a value takes the rest of its word or, with
    /// nothing left, the next argument. A letter the interpreter does not have leaves no script
    /// named, rather than a guess at where the options end.
    static func script(_ arguments: [String]) -> String? {
        guard let program = arguments.first, !rewritten(arguments) else { return nil }
        let name = (program.split(separator: "/").last.map(String.init) ?? program).lowercased()
        let family = Family(name)
        var index = 1
        var skippedCommand = false
        while index < arguments.count {
            let argument = arguments[index]
            index += 1
            // A shell reads a lone `-` as it reads `--` (POSIX sh, bash, zsh): the script is next.
            if argument == "--" || (argument == "-" && family == .shell) {
                return index < arguments.count ? named(arguments[index]) : nil
            }
            // Any other interpreter reads its script from standard input then, and what follows
            // are that script's arguments.
            if argument == "-" { return nil }
            if argument.hasPrefix("-") || (family == .shell && argument.hasPrefix("+")) {
                switch family.option(argument) {
                case .inline, .standardInput, .unknown:
                    return nil
                case .module(let attached):
                    let module = attached ?? (index < arguments.count ? arguments[index] : nil)
                    return module.flatMap(named).map { "-m " + $0 }
                case .flag(let takesNext):
                    if takesNext { index += 1 }
                }
                continue
            }
            if family == .runner, !skippedCommand {
                // `deno eval CODE`: the code follows on the command line.
                if family.inlineCommands.contains(argument) { return nil }
                // `bun run x.ts`, `deno run x.ts`: the command comes before the script.
                if family.commands.contains(argument) {
                    skippedCommand = true
                    continue
                }
            }
            return named(argument)
        }
        return nil
    }

    /// An argument as a script's name. nil for an empty one, and for one that reads as an
    /// environment string, `NAME=value` with no `/` before the `=`. KERN_PROCARGS2 gives the
    /// arguments and then the environment with nothing between them, and a title as long as the
    /// arguments leaves no NUL to count them by: the argument after it is then the process's
    /// first environment string, which can hold a token and must not reach an event.
    static func named(_ argument: String) -> String? {
        guard !blank(argument) else { return nil }
        if let equals = argument.firstIndex(of: "="), !argument[..<equals].contains("/") { return nil }
        return argument
    }

    /// What one option word of a command line is.
    enum Option: Equatable {
        /// An option; `takesNext` when its value is the next argument.
        case flag(takesNext: Bool)
        /// The code follows on the command line: there is no script to name.
        case inline
        /// The script comes on standard input.
        case standardInput
        /// python's `-m`: the module, when it is in the same word (`-mpip`).
        case module(String?)
        /// A letter the interpreter does not have.
        case unknown
    }

    /// The letters an interpreter takes after one dash.
    struct Letters {
        /// Options with no value. nil: any letter that is none of the others, for the shells,
        /// whose letters differ from one shell to the next.
        var flags: Set<Character>?
        /// Options whose value is the rest of the word, or the next argument when nothing is left.
        var value: Set<Character> = []
        /// Options whose value, when they have one, is the rest of the word and never the next
        /// argument: perl's `-i.bak` and `-Mstrict`, and what follows a `:` (ruby's `-W:deprecated`).
        var attached: Set<Character> = []
        /// Options whose value is the digits right after them, and the letters go on after those:
        /// perl's `-l` and `-0` (`-lne`, `-0777ne`), ruby's `-W2`.
        var numbered: Set<Character> = []
        /// Options whose code follows on the command line.
        var inline: Set<Character> = []
        /// Options that read the script from standard input.
        var standardInput: Set<Character> = []
        /// python's `-m`.
        var module: Character?
    }

    /// The options that matter, by interpreter.
    enum Family: Equatable {
        case python, node, runner, ruby, perl, shell, osascript, other

        init(_ name: String) {
            let letters = String(name.prefix { $0.isLetter })
            switch letters {
            case "python", "pythonw", "pypy": self = .python
            case "node", "nodejs": self = .node
            case "bun", "deno": self = .runner
            case "ruby": self = .ruby
            case "perl": self = .perl
            case "sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish": self = .shell
            case "osascript": self = .osascript
            default: self = .other
            }
        }

        /// Options, written whole, whose code follows on the command line: there is no script to
        /// name.
        var inline: Set<String> {
            switch self {
            case .python: ["-c"]
            case .node, .runner: ["-e", "--eval", "-p", "--print"]
            case .ruby: ["-e"]
            case .perl: ["-e", "-E"]
            case .shell: ["-c"]
            case .osascript: ["-e"]
            case .other: ["-c", "-e"]
            }
        }

        /// Options, written whole, that take the next argument as their value. node's `-c` checks
        /// a script and takes no value; bun's and deno's names a configuration file. perl's `-M`
        /// and `-m` take their module in the same word only.
        var takesValue: Set<String> {
            switch self {
            case .python: ["-W", "-X", "--check-hash-based-pycs"]
            case .node: ["-r", "--require", "--import", "--loader", "--experimental-loader", "-C",
                         "--conditions", "--input-type", "--title", "--env-file", "--config"]
            case .runner: ["-r", "--require", "--import", "--loader", "--experimental-loader", "-C",
                           "--conditions", "--input-type", "--title", "--env-file", "--config", "-c"]
            case .ruby: ["-I", "-r", "-C", "-E"]
            case .perl: ["-I"]
            case .shell: ["-o", "+o", "-O", "+O", "--rcfile", "--init-file"]
            case .osascript: ["-l", "-s"]
            case .other: []
            }
        }

        /// The letters this interpreter takes after one dash, from its manual. nil where a word is
        /// only looked up whole, as before 1.2.2: bun and deno, whose options differ by command,
        /// and the interpreters with no table of their own.
        var letters: Letters? {
            switch self {
            case .python:
                Letters(flags: Set("bBdEhiIOPqRsSuvVx?"), value: Set("WX"), inline: ["c"], module: "m")
            case .node:
                Letters(flags: Set("chiv"), value: Set("rC"), inline: Set("ep"))
            case .ruby:
                Letters(flags: Set("acdhlnpsSUvwy"), value: Set("CEIrX"), attached: Set("FiKx:"), numbered: Set("0TW"),
                        inline: ["e"])
            case .perl:
                Letters(flags: Set("acdfghnpsStTuUvwWX"), value: ["I"], attached: Set("CDFimMVx:="), numbered: Set("0l"),
                        inline: Set("eE"))
            case .shell:
                Letters(flags: nil, value: Set("oO"), inline: ["c"], standardInput: ["s"])
            case .osascript:
                Letters(flags: ["i"], value: Set("ls"), inline: ["e"])
            case .runner, .other:
                nil
            }
        }

        /// What `argument`, a word that starts with `-` (or `+`, for a shell), is. A long option
        /// and a word in `inline` or `takesValue` are read whole (`--eval`, `--eval=CODE`,
        /// `--require`). Any other word is a group of letters, read one by one until one of them
        /// takes the rest: `-uc` is `-u` and `-c`, `-Wignore` is `-W` with its value, `-euo` takes
        /// the next argument for its `-o`, and perl's `-lne` is `-l`, `-n` and `-e`.
        func option(_ argument: String) -> Option {
            if inline.contains(argument) { return .inline }
            if takesValue.contains(argument) { return .flag(takesNext: true) }
            if argument.hasPrefix("--") {
                if let equals = argument.firstIndex(of: "="), inline.contains(String(argument[..<equals])) { return .inline }
                return .flag(takesNext: false)
            }
            guard let letters else { return .flag(takesNext: false) }
            var rest = argument.dropFirst()
            while let letter = rest.first {
                rest = rest.dropFirst()
                if letters.inline.contains(letter) { return .inline }
                if letters.standardInput.contains(letter) { return .standardInput }
                if letters.module == letter { return .module(rest.isEmpty ? nil : String(rest)) }
                if letters.value.contains(letter) { return .flag(takesNext: rest.isEmpty) }
                if letters.attached.contains(letter) { return .flag(takesNext: false) }
                if letters.numbered.contains(letter) {
                    rest = rest.drop { $0.isASCII && $0.isNumber }
                    continue
                }
                if let flags = letters.flags, !flags.contains(letter) { return .unknown }
            }
            return .flag(takesNext: false)
        }

        /// `bun` and `deno` commands that run a script.
        var commands: Set<String> { ["run", "x", "test"] }

        /// `deno eval`, whose code follows on the command line.
        var inlineCommands: Set<String> { ["eval"] }
    }

    /// The process's current folder, to make a relative script absolute.
    static func currentFolder(pid: pid_t) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        let path = withUnsafeBytes(of: &info.pvi_cdir.vip_path) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        return path.hasPrefix("/") ? path : nil
    }
}
