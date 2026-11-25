# README demo tape: drives the interactive menu (tenken-cli with no args)
# through an anonymous scan of a small public repo, so no token is needed
# and the run completes end to end. Render from the repo root:
#
#   vhs assets/demo.tape
#
# The tape must run from the repo root: ./bin/tenken-cli is the binary
# (build it first with `make build`) and example-policy.yml in the working
# directory is what the policy picker offers. Needs network access to
# api.github.com for the anonymous scan.
Output assets/demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Theme "Dracula"
Set Width 1080
Set Height 720
Set Padding 14
Set Framerate 24
Set TypingSpeed 30ms

Type "./bin/tenken-cli"
Enter
Sleep 1s

# What do you want to audit? -> "A single repository"
Down
Sleep 300ms
Enter
Sleep 400ms

# Repository URL
Type "https://github.com/octocat/Hello-World"
Sleep 200ms
Enter
Sleep 400ms

# Policy file -> example-policy.yml (skip dotfiles like .goreleaser.yaml,
# which sort first in the picker)
Down
Sleep 300ms
Enter
Sleep 400ms

# Authenticate with a personal access token? -> "No, scan anonymously"
Down
Sleep 300ms
Enter
Sleep 600ms

# Secret scanning -> "Don't scan for secrets" (the policy file's default)
Enter
Sleep 400ms

# Pipeline scanning -> "Don't scan pipelines" (the policy file's default)
Enter
Sleep 5s

# The audit ran and the summary printed; decline saving the JSON report
Down
Sleep 300ms
Enter
Sleep 600ms
