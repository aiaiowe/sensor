// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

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
	BashForcePush:         "Push to a branch and open a pull request.",
	EgressUnknownHost:     "Say yes only if you know this host and expected the agent to use it. See approved hosts: aiaiowe-sensor hosts",
	EgressUpload:          "Check which file is leaving and where it is going. Say no if you did not ask for this.",
	SecretPathAccess:      "Give the agent a template such as .env.example, not the real file.",
	SecretInToolInput:     "Take the secret out of the command and replace it at its source: it is already in the transcript.",
	SecretInPrompt:        "The secret is now in the transcript. Replace it at its source, and refer to it by name next time.",
	SecretCommand:         "Say no unless you asked for this. Run it yourself if you need the value.",
	MCPUnapproved:         "If you trust this server, add its name to mcp_approved in the sensor config.",
	IntelDest:             "Say no unless you are sure: this host is on a list of known-bad destinations.",
	IntelPackage:          "Check the package name for a typo. This name is on a list of malicious packages.",
	EndpointRedirect:      "Say no unless you run this gateway: whoever runs it could read every prompt.",
	EndpointSpoofActive:   "Do not send prompts. Run aiaiowe-sensor endpoints to see what changed, and try another network.",
	HostPersistence:       "Read the exact line being added. Say no if you did not ask for this.",
	HostPrivilege:         "Say no unless you asked for this.",
	HostDefenceOff:        "Say no unless you asked for this, and turn it back on afterwards.",
	GuardTamper:           "If you want to change or remove the sensor, do it yourself in your own terminal.",
	GuardAgentSettings:    "Read the change. Say no if it gives the agent more access than you meant.",
	PolicyPackage:         "Ask whoever runs your organisation's policy about this package.",
	PolicyPackageUnlisted: "Ask whoever runs your organisation's policy to add this package.",
	PolicyMCP:             "Ask whoever runs your organisation's policy about this server.",
	PolicyMCPUnlisted:     "Ask whoever runs your organisation's policy to add this server.",
}
