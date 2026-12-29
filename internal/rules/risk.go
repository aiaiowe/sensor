// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

// Risk says what could happen if a call that a rule stops went ahead. Fixed
// text of ours for both the person and the agent, which may have been tricked
// and would then play it down.
var Risk = map[string]string{
	BashDestructive:       "Everything in that folder is deleted at once, with no bin to get it back from. A wrong path or an empty variable is enough.",
	BashDiskWipe:          "The disk is overwritten. What was on it is lost, and the computer may no longer start.",
	BashPipeToShell:       "Whoever controls that address decides what runs on this computer, with your rights, and can send you something else than they send others.",
	BashObfuscated:        "The hidden text can do anything that you can: read your keys, send files away or install something that stays.",
	BashReverseShell:      "Someone else can type commands on this computer as you, and read and change all that you can.",
	BashDownloadRun:       "The file can do anything that you can: read your keys, send files away or install something that stays.",
	BashDataLoss:          "The data may be gone for good, also for the people who use it.",
	BashLiveChange:        "If this is production, people who use it may notice at once: something can go down, be replaced or be deleted.",
	BashForcePush:         "Commits of other people can disappear from the shared branch.",
	EgressUnknownHost:     "What the command sends, such as code or keys, reaches someone you may not know, and what it fetches may hold orders for the agent.",
	EgressGitOwner:        "Whoever owns that place can read the code, its whole history and any key in it. Deleting it later may not take it back.",
	BashCommandOrigin:     "Whoever wrote that text may have chosen what is downloaded, and it runs with your rights: it can read your keys and files.",
	EgressUpload:          "Once the file is sent you can't take it back. It may hold code, keys or data about people.",
	SecretPathAccess:      "The keys in this file would be in the agent's conversation, which leaves this computer. Whoever has them can sign in as you.",
	SecretInToolInput:     "The key would be passed on in clear text, and can end up in logs, in the shell's history or with someone else.",
	SecretInPrompt:        "The key is part of the conversation, which leaves this computer.",
	SecretInPush:          "Whoever finds the key can sign in as you or your service. Programs search public repositories for keys all the time.",
	SecretCommand:         "The key would be in the agent's conversation, which leaves this computer. Whoever has it can sign in as you.",
	MCPUnapproved:         "The program or service behind this name sees what the agent sends it, and its answers can give the agent orders.",
	IntelDest:             "This address is known from attacks. It can take your data or send harmful code.",
	IntelPackage:          "A package on this list runs its own code when it is installed or used, for example to steal keys.",
	EndpointRedirect:      "Someone else could read and change all that you and Claude send each other.",
	EndpointSpoofActive:   "Your prompts could go to someone who poses as Anthropic.",
	HostPersistence:       "It runs again by itself, also after this session has ended, and few people look there.",
	HostPrivilege:         "Whoever gets these rights can change everything on this computer.",
	HostDefenceOff:        "The next attack is not stopped, or leaves no trace.",
	GuardTamper:           "Without the sensor nothing checks what the agent does. Tricking an agent into this is a usual first step of an attack.",
	GuardAgentSettings:    "The agent could then do things without asking you, in later sessions as well.",
	SandboxLeave:          "The command can then change or delete any of your files, read your keys and send data anywhere, as if you had no sandbox.",
	SandboxProject:        "Commands in this project could then reach files and hosts that the sandbox is meant to keep from them.",
	PolicyPackage:         "Your organisation has a reason to restrict this package, such as a known fault in it.",
	PolicyPackageUnlisted: "Nobody at your organisation has checked this package yet.",
	PolicyMCP:             "Your organisation has a reason to restrict this server. It would see what the agent sends it.",
	PolicyMCPUnlisted:     "Nobody at your organisation has checked this server yet. It would see what the agent sends it.",
}

// Risk is what could happen if the call went ahead, or "" for a hit with a
// reason of its own, which says it itself.
func (h Hit) Risk() string {
	if h.risk != "" {
		return h.risk
	}
	if h.removes {
		return "Something that you rely on may stop running."
	}
	switch h.Reason {
	case Registry[h.RuleID].Reason:
		return Risk[h.RuleID]
	case bombReason:
		return "The computer stops answering and has to be restarted. Work that was not saved is lost."
	}
	return ""
}
