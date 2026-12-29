// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "regexp"

// Advice tells the person what to do about each rule that can stop or
// question an action. Static text, like Registry's reasons.
var Advice = map[string]string{
	BashDestructive:       "Delete a named subfolder instead. If you do mean this, run it yourself in your own terminal.",
	BashDiskWipe:          "Check the device name, then run it yourself in your own terminal if you mean it.",
	BashPipeToShell:       "Download the script to a file, read it, then run it.",
	BashObfuscated:        "Decode the text and read it before anything runs it. Ordinary work rarely needs this.",
	BashReverseShell:      "Stop this session and find out what the agent just read: a web page, issue or file may be giving it orders.",
	BashDownloadRun:       "Say no, read the downloaded file, then allow it if it is what you expect.",
	BashDataLoss:          "Check the target and that a backup exists. Say no if you did not ask for this.",
	BashLiveChange:        liveAdvice,
	BashForcePush:         "Push to a branch and open a pull request.",
	EgressUnknownHost:     "Say yes only if you know this host and expected the agent to use it. See approved hosts: aiaiowe-sensor hosts",
	EgressGitOwner:        "Say yes only if you know this owner and want the project's code to go there. See approved owners: aiaiowe-sensor hosts",
	BashCommandOrigin:     "Say yes only if you know this package or address and wanted it. Text on a page or in an issue can be written to make the agent run something. Your own MCP servers, and how to turn this off: https://github.com/aiaiowe/sensor/blob/main/docs/command-origin.md",
	EgressUpload:          "Check which file is leaving and where it is going. Say no if you did not ask for this.",
	SecretPathAccess:      "If the agent needs one setting from this file, look it up yourself and pass on that value, not the secret.",
	SecretInToolInput:     "Take the secret out of the command and replace it at its source: it is already in the transcript.",
	SecretInPrompt:        "The secret is now in the transcript. Replace it at its source, and refer to it by name next time.",
	SecretInPush:          pushedAdvice,
	SecretCommand:         "Say no unless you asked for this. Run it yourself if you need the value.",
	MCPUnapproved:         "If you trust this server, add its name, as shown here, to mcp_approved in the sensor config.",
	IntelDest:             "Say no unless you are sure: this host is on a list of known-bad destinations.",
	IntelPackage:          "Check the name for a typo. This package or extension is on a list of malicious ones.",
	EndpointRedirect:      "Say no unless you run this gateway: whoever runs it could read every prompt.",
	EndpointSpoofActive:   "Do not send prompts. Run aiaiowe-sensor endpoints to see what changed, and try another network.",
	HostPersistence:       "Read the exact line being added. Say no if you did not ask for this.",
	HostPrivilege:         "Say no unless you asked for this.",
	HostDefenceOff:        "Say no unless you asked for this, and turn it back on afterwards.",
	GuardTamper:           "If you want to change or remove the sensor, do it yourself in your own terminal.",
	GuardAgentSettings:    "Read the change. Say no if it gives the agent more access than you meant.",
	SandboxLeave:          "If you do not see why it needs more than the project folder, say no and ask the agent. To forbid this for good: /sandbox, Overrides, Strict sandbox mode.",
	SandboxProject:        "Read the setting. Say no if you did not make it yourself and do not see why this project needs it.",
	PolicyPackage:         "Ask whoever runs your organisation's policy about this package.",
	PolicyPackageUnlisted: "Ask whoever runs your organisation's policy to add this package.",
	PolicyMCP:             "Ask whoever runs your organisation's policy about this server.",
	PolicyMCPUnlisted:     "Ask whoever runs your organisation's policy to add this server.",
}

const (
	bombReason         = "This is a fork bomb: it starts copies of itself until the machine stops. AIAIOWE policy blocks it."
	bombAdvice         = "To write about one in a file, have the agent use its Edit or Write tool."
	leaveUnknownReason = "The agent wants to run this command outside Claude Code's sandbox. AIAIOWE cannot tell whether that sandbox is on here. If it is, the command could then write to any of your files and reach any host."
	openedReason       = "The command asks Claude Code to open its sandbox, if that is on, to a network destination that is not on the AIAIOWE egress allow-list."
	verbReason         = "This starts the AIAIOWE sensor, but which of its commands is not written out here, so AIAIOWE cannot tell whether it changes the sensor. Write the command out, such as aiaiowe-sensor check."
	marksReason        = "Only you can say whether a question was needed, so an agent may not answer that for you. To do it, run aiaiowe-sensor review in your own terminal."
	unnamedReason      = "The words after the program are those of an approval that only you may give the AIAIOWE sensor, and AIAIOWE cannot tell which program this starts. If it is another one, write its name out instead of the variable."
	scriptAdvice       = "This is in a script that the command can run, not in the command itself. Open the file at that line, and say no unless you know it and want it to run."
	scriptDenied       = "This is in a script that the command can run, not in the command itself. Open the file at that line."
	decodesReason      = "This inline script decodes a text and also starts a program. The two may have nothing to do with each other, but AIAIOWE cannot rule out that it runs what it decodes."
	decodesAdvice      = "Say yes if you can see what it decodes and which program it starts. If not, say no and ask the agent."
	scriptsReason      = "This command runs more script files than AIAIOWE reads for one call, or they took too long to read, so not all of them were checked."
	partReason         = "AIAIOWE could not read all of this script file: a part of it is broken or unusual, or it holds more commands than are read. The rest was not checked."
	partAdvice         = "Open the file and look at it before you say yes."
	scriptsAdvice      = "Say no and have the agent run them in smaller groups, or read the rest yourself."
	unreadReason       = "Part of this command is not complete shell, or is too long or nested to read, so AIAIOWE cannot tell what it would run."
	unreadAdvice       = "Say no and have the agent write it more simply: finished quotes, fewer nested commands, long text in a file."
)

// secretAdvice picks the next step that fits the credential file p names.
func secretAdvice(p string) string {
	for _, a := range secretKinds {
		if a.re.MatchString(p) {
			return a.next
		}
	}
	return Advice[SecretPathAccess]
}

// forFolder sets what a hit for a credential folder says. copies is for a
// command that takes all of it.
func (h *Hit) forFolder(folder string, copies bool) {
	h.Advice = secretAdvice(folder + "/")
	if copies {
		h.risk = folderRisk
		h.Advice += " If you want a copy of the folder, make it yourself."
	}
}

const folderRisk = "This takes every key and login in the folder. Whoever gets hold of the copy, or of the agent's conversation, can sign in as you."

var secretKinds = []struct {
	re   *regexp.Regexp
	next string
}{
	{regexp.MustCompile(`\.env\b`), "Give the agent a template such as .env.example, not the real file."},
	{regexp.MustCompile(`\.ssh/|id_(?:rsa|ed25519|ecdsa)|\.gnupg/|\.(?:pem|p12|pfx|key)\b`), "Keep private keys away from the agent. If it needs to connect somewhere, load the key into ssh-agent yourself."},
	{regexp.MustCompile(`\.aws/|gcloud/|\.azure/|\.kube/|\.docker/|gh/hosts|\.terraform\.d/`), "Have the agent run the tool itself (aws, gcloud, kubectl, gh): it signs in without the agent reading this file."},
	{regexp.MustCompile(`Login Data|Cookies|cookies\.sqlite|logins\.json|key4\.db|Keychains|keychain-db|\.kdbx|binarycookies|\.password-store|/etc/|/proc/`), "Find out why the agent wanted this. Ordinary coding work does not read saved passwords, cookies or system accounts."},
}
