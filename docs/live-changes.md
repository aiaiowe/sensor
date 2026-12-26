# Before a command changes something live

An agent can deploy as easily as it runs a test. So the sensor asks you before a command that changes something that is running: `terraform apply`, `aws cloudformation deploy`, `kubectl apply`, `cdk deploy`, `vercel --prod` and the others on [this list](dangerous-commands.md). The rule is `aiw.bash.live_change`.

```text
CHECK THIS  TARGET  stack web, profile live
  Why:   This changes something live. It may be production: AIAIOWE can't tell.
  What it does, as far as AIAIOWE can tell:
  - cd infra: Moves to another folder.
  - aws cloudformation deploy --stack-name web ...: Works out the changes to a CloudFormation stack and makes them at once.
```

* **Target** is what the command names: account profile, region, stack, cluster context, namespace, bucket. If it names nothing, the question says so. If Claude Code was started with `AWS_PROFILE` set, or your Kubernetes file has a current context, those are shown too. For a script, the question also names the file and the line.
* **The sensor never says that something is production, or that it isn't.** It cannot know.
* **What it does** comes from the sensor's own tables, not from the agent. [How that works](explanations.md).
* **Yes** covers this one run and is not remembered.

It looks at the command, not at the template. Editing a CloudFormation file changes nothing until a command uses it, so an edit draws no question.

## What passes

Plans, previews and rehearsals: `terraform plan`, `cdk diff`, `--dry-run`, `--no-execute-changeset`, creating a change set. Reading passes too. So does deleting one pod by its name, since the cluster usually starts a new one, and an address on this machine, such as LocalStack, if it stands in the command itself (`--endpoint-url`, or `AWS_ENDPOINT_URL=` in front of `aws`).

For AWS, the sensor knows the operations that only read and asks about all others, also about those that AWS adds later. For other tools it knows the commands that change something.

## Where it looks

In commands, in the scripts, makefiles and `package.json` entries that a command runs, and behind `npx`, `pnpm exec`, `yarn`, `bunx`, `uvx`, `conda run`, `nix run`, `mise exec` and tools that set variables first, such as `dotenv` and `chamber exec`.

## Test accounts and clusters

Name them in your own terminal, and changes there no longer draw this question:

```sh
aiaiowe-sensor targets trust profile:dev        # aws, cdk, sam, eksctl with --profile dev
aiaiowe-sensor targets trust context:staging    # kubectl --context, helm --kube-context
aiaiowe-sensor targets trust project:play       # gcloud --project
aiaiowe-sensor targets trust subscription:test  # az --subscription
aiaiowe-sensor targets                          # list
aiaiowe-sensor targets forget profile:dev
```

* The command itself must name the target. `AWS_PROFILE=dev` is not enough: other variables can overrule it.
* It does not count if the same line could lead somewhere else: another `--server` or `--endpoint-url`, a new `KUBECONFIG`, a file read with `source`. The question then says so.
* For `gcloud` and `az` it does not count if the command also names something by its full path, such as `/subscriptions/...`, or changes a project itself.
* It does not count for `terraform` and `pulumi`. Their files can name another account.
* While you have test targets, the sensor also asks before a command gives a name to another account or cluster, such as `kubectl config set-context`, `kubectx new=old` or `aws eks update-kubeconfig --alias`. It does not know every tool that can do that. The question says that this is the reason.
* It answers this question alone. `terraform destroy` or `delete-stack` still asks. An agent cannot add a target.

**A Kubernetes cluster on this machine** passes without that if two things hold: its context has the name that kind, k3d, minikube, Docker Desktop, Rancher Desktop, OrbStack or Colima gives it, and its address in your Kubernetes file is this machine. If a script, `make` or `npm` runs first in the same command, name the cluster as well (`--context kind-dev`): what runs first could switch to another one. A cluster in a virtual machine with an address of its own, as with minikube on Linux, does not pass: name it as a test target. Nor does a cluster that the same command creates, k3s, a `KUBECONFIG` with more than one file, or `skaffold` and `helmfile`, whose files can name another cluster.

For that the sensor reads the file that `kubectl` uses, `~/.kube/config` or `$KUBECONFIG`. It keeps the name of the current context and the address, for this one question.

The sensor learns which file that is from Claude Code. Claude Code starts `aiaiowe-sensor hook-send` for each check, which sends `KUBECONFIG`, `HELM_KUBECONTEXT` and `AWS_PROFILE` to the sensor on this machine, in the `X-Aiaiowe-Target` header. They are used for that one call. The names of the profile and of the current context can appear in the question, which the agent can see as well. The sensor does not log them or send them anywhere else.

This needs managed settings that start `hook-send`, as those of v0.13.1 and later do, and a restart of sessions that are older than these. Without them the sensor asks about local clusters too. If you connect Claude Code by hand, merge `~/.aiaiowe/managed-settings.json` again.

## Where nobody can answer

With `claude -p`, in a GitHub Action or in a program that uses the SDK, a question is a refusal. If an unattended agent has to deploy, set the rule to `record`.

## To change or turn it off

1. Set `"overrides": {"aiw.bash.live_change": "record"}` under `rules` in `~/.aiaiowe/sensor.json`, or `"deny"` to refuse such commands.
2. Restart the sensor. For a second or two, Claude Code refuses shell, web and MCP calls. macOS: `launchctl kickstart -k gui/$(id -u)/uk.aiaiowe.sensor`. Linux: `systemctl --user restart aiaiowe-sensor`.

**Before you go back to an older version, remove that line.** An older sensor does not know the rule and does not start with it. If you forget, the installer stops before it changes anything and names the line. For an organisation policy: upgrade every sensor first.

If you turned off the question about data loss (`aiw.bash.data_loss`), some of those commands now draw this one, such as `aws s3 rm --recursive`.

With `deny`, test targets and local clusters are refused too. An [organisation policy](policy.md) can set the rule as well.

## What it misses

* A `git push` that starts a deploy.
* A program that isn't on the list, among them other hosting platforms, database tools and small wrappers around `kubectl` or `terraform`.
* Code that calls a cloud service itself, such as Python with boto3, and MCP servers that you approved.
* Changes inside a container: `docker run hashicorp/terraform apply`.
* `DELETE FROM` without a `WHERE`, and database migrations.
* A function or alias from your own start-up files, such as `k` for `kubectl apply`: the sensor sees only its name.
* The same through an API: `gh api -X PUT .../merge`, or `curl`.
* Tools that take the command as one text (`sops exec-env f '...'`, `nix-shell --run`), and `python3 -m awscli`.
* Wrappers that take the program from a file or a list of tasks, such as `hatch run prod:deploy`, `nix-shell -p terraform --run '...'` or `devbox run deploy`.
* A different program of the same name that an earlier change of `PATH` puts first.
* What a program does inside the cluster or on a server: `kubectl exec`, `salt-call`.
* An Ansible task that runs although the playbook is started with `--check`.
* `terraform test`, which can create real things for a while, and `Start-Process` in PowerShell.
* A file that names a remote cluster like a local one and reaches it through a tunnel on this machine.
* A playbook with `-i localhost,` or `-c local` can still change a cloud account through its modules. It passes.
* What the change will do in detail. For that, read the plan.

It also asks too often:

* A script with a deploy branch, whichever branch you run, or that defines a function for a deploy and does not call it. If you only read files with `source`, functions that nothing calls draw no question, unless a command there gets its name from a variable or from `eval`: that could be any of them. Your own start-up files (`~/.zshrc`, `~/.bashrc` and what they load) are left out of this rule for that reason.
* LocalStack behind an earlier `export AWS_ENDPOINT_URL=`.
* A copy from S3 to a variable that does not look like a folder: `aws s3 cp s3://a/x "$DEST"`.
* A few AWS operations that only read but have unusual names. We compared all 20,956 operations of the AWS library with this rule: of the 2,827 that AWS marks as reading, 19 ask.
* A pod deleted by label, or several at once, or by a variable without quotes: `kubectl delete pod $POD`. In quotes, `"$POD"` counts as one pod and passes.
* A file read with `source` that holds a helper such as `run() { "$@"; }` and uses it, if it also has a function for a deploy.
* Repeating a pipeline that only tests: `gh run rerun --failed`, `gh workflow run`, `glab ci retry`. The sensor can't see what the pipeline does.
* A `SELECT` through `aws redshift-data` or `aws rds-data`.
* A change on a cluster that you trust, after a command that logs in to another one, such as `aws eks update-kubeconfig`, while you trust only the AWS profile.
* `uv run --group aws pytest` or `--extra aws`, where the name of a group is also the name of a tool.
* `make -n deploy`, and previews such as `wrangler pages deploy --branch x`.

## Where it is kept

`~/.aiaiowe/known_targets.json`, mode 0600: the names and the dates. It stays on this machine. The metrics server learns that the rule matched, as with every rule, and nothing about the command or the target ([schema.md](schema.md)).

## What we measured

We ran the rule on public code that it was not written for. New questions, compared with the version before:

| What | Files or commands | New questions |
| :- | -: | -: |
| Commands from public Claude Code sessions | 8,384 | 0 |
| Scripts from well-known projects, without the test files of Ansible and Salt | 17,799 | 96 |
| Scripts from 57 infrastructure projects | 1,523 | 126 |

The first number says little: nobody in those sessions worked on cloud infrastructure. Most of the 96 are `kubectl` and `helm` in the test scripts of Kubernetes tools.
