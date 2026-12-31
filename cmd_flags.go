package main

import (
	"flag"
	"strings"
)

// parseMixed parses flags that stand before, between or after the positional
// arguments and returns the positionals. flag.Parse alone stops at the first
// positional and leaves every later flag unread, so `import ssh-config FILE
// --dry-run` wrote the config. Everything after `--` is positional.
func parseMixed(fs *flag.FlagSet, args []string) []string {
	var positional []string
	for {
		_ = fs.Parse(args)
		rest := fs.Args()
		if len(rest) == 0 {
			return positional
		}
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			return append(positional, rest...)
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// parseFlagsOnly is for commands without positional arguments. A stray word
// is refused, because the flags after it (--dry-run among them) would be lost.
func parseFlagsOnly(fs *flag.FlagSet, args []string) {
	if extra := parseMixed(fs, args); len(extra) > 0 {
		fatal(fs.Name() + " takes no positional arguments; unexpected: " + strings.Join(extra, " "))
	}
}
