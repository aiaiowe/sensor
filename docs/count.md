# The weekly count of installs

We want to know how many people use the sensor, and which versions, without knowing who they are. So a sensor can tell our server once a week that it is running. This page says exactly what it sends, when, and how to turn it off. Code: [`internal/count`](../internal/count).

## What it sends

One request, with no body:

```
POST https://metrics.aiaiowe.uk/v1/count?v=0.22.0&os=darwin&arch=arm64&age=2-4w
User-Agent: aiaiowe-count
```

| Field | Values |
| :- | :- |
| `v` | The version, if it is a plain number such as 0.22.0, else `other` |
| `os` | `darwin` (macOS), `linux`, `other` |
| `arch` | `amd64`, `arm64`, `other` |
| `age` | How long ago the sensor was first set up here: `0-1w`, `2-4w`, `5-26w`, `27w+` |

There is no name, ID, random number, cookie or key in it, so nothing in a request links it to another one. It uses a connection of its own, which it closes afterwards.

The address is `count.url` in `~/.aiaiowe/sensor.json`. It can only be ours, or empty for no count: with another one the sensor does not start.

As with any request, our server sees your address on the internet. It holds the address in memory for up to an hour, to limit how much one address can add, and writes it nowhere. It keeps only totals per week, for about three years: how many requests, how many for each version, for each system and processor, and for each age. It does not keep which version came with which system. With the address, our server could link one week's request to the next, or to the [usage figures](usage.md) of a sensor with an account. It does not, but you have to trust us on that. If you use a proxy, the proxy sees the request too, and whoever answers your DNS queries sees the name `metrics.aiaiowe.uk`.

## When

* Once in a calendar week (UTC), and never in the first 24 hours after the count was turned on.
* For the weeks after, the sensor draws a random moment, from Monday to Thursday, a week ahead. The request leaves within two hours after it. If the sensor is not running then, the request follows within two hours of its next start. So if you switch your computer off at night, the time can show roughly when you started work.
* The first request is due 24 to 48 hours after the count was turned on, on any day, and leaves within two hours after that. If this install was counted already in that week, it comes the week after.
* If the server does not take the request, the sensor tries again after at least 6 hours, and at most three times in all. Then it waits for the next week.
* Only the background sensor counts itself. A build machine or cloud session that starts the sensor for single calls does not.

## See it

`aiaiowe-sensor count` shows whether the count is on, the request word for word, and the moment drawn for the next one. It sends nothing. Each request that was made is in `~/.aiaiowe/count.log`; `count.json` beside it holds when the count was turned on, the last week counted and the next moment, and after a failure when it last tried and how often. It also says why a request was not counted: no connection, timed out, or the number the server answered. The line is written before the request goes out: if it cannot be written, nothing is sent.

## Who is counted

The installer names the count in the list that it shows before it changes anything, and turns it on when you say yes to that list. To install without it, answer no and run the installer with `-no-count`.

It stays off with `-no-count`, and unless you add `-count` also with `-no-feed`, with `-yes`, and when nobody is there to answer. None of the last three stops a count that is on already. After you removed the sensor, or went back to a version without the count, it is asked for as if it were new. Running the installer for the version you already have does not offer it: use `-count`.

## Turn it off

| For | Do |
| :- | :- |
| Yourself, now and on later upgrades | Run the installer with `-no-count` (`aiaiowe-install -no-count` with Homebrew). `-count` undoes it |
| A machine, at once, whatever its settings say | As root, create the empty file `/usr/local/libexec/aiaiowe/no-count`. The running sensor looks for it before each request, and later upgrades respect it. Removing the sensor removes the file, so the next install asks again |

The file is for everybody who uses the machine: if one of them runs the installer with `-count`, it is removed, and the sensors of the others count again if their settings say so. `-no-count` also clears your own setting, so nobody else can turn yours on again.

A sensor without the count works in every way like one with it.

## What the numbers cannot tell us

Anybody can send such a request, so a total can be too high. Machines that are switched off for a week, or that turned the count off, are missing. We treat the totals as an estimate.
