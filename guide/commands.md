# Commands

`limentin` without anything shows all of them.

Those for a running gateway find it by its socket. If yours is somewhere else than usual, put it after the command, or into `LIMENTIN_SOCKET`. They need the rights of the user of the gateway, so with the installed one: `sudo`. With `--json`, the answer is as the API gives it.

## Configs

| Command | Does |
|---|---|
| `limentin <command> --help` | Shows how a command is written |
| `limentin new` | Lists the templates |
| `limentin new <template> <file> <name>=<value>...` | Writes a config from one |
| `limentin check <config.toml>` | Says whether it is good, and otherwise what is wrong |
| `limentin run <config.toml>` | Runs a gateway. `--name` says which one it is among several |
| `limentin schema` | Every option, as a JSON Schema |

## A running gateway

| Command | Does |
|---|---|
| `limentin status` | What everything is doing |
| `limentin console` | Shows the console in a browser. `--only-look` changes nothing, `--port` takes another port |
| `limentin reload` | Uses the file after a change |
| `limentin save` | Writes the config in use into the file |
| `limentin history` | The last configs |
| `limentin return <number>` | Goes back to one of them |
| `limentin changes` | Who changed what |
| `limentin upgrade` | Lets the new version of the program take over |

## Finding out

| Command | Does |
|---|---|
| `limentin explain [<method>] <url> [<header>:<value>]...` | Says what would become of a request, rule by rule. `--from` plays another client |
| `limentin capture ["<condition>"]` | Shows the next requests. `--count`, `--seconds`, `--bodies` |
| `limentin found <filter>` | What the filter for attacks has found |

## Changes that can't wait

| Command | Does |
|---|---|
| `limentin server <pool> <address> enabled\|drain\|offline` | Takes a server out, or back in |
| `limentin table <table> [<key> <value>]` | Shows or changes a table. `--remove` instead of a value takes an entry away |
| `limentin purge <cache> <address>` | Forgets an answer. `<beginning>*`, `--tag <tag>` and `--all` forget more |
| `limentin sign-out <sign-in> <user>` | Ends the sessions of somebody |

## Keys and certificates

| Command | Does |
|---|---|
| `limentin key <name> [<plan>] [--file <file>]` | Makes an API key, and the line for the file with the keys. With `--file`, the line is added there |
| `limentin sign <secret file> <address> <minutes> [<for whom>]` | Makes a link that ends |
| `limentin authority create <folder>` | A private authority for certificates |
| `limentin authority sign <folder> <name> <host>...` | A certificate from it |
| `limentin authority revoke <folder> <name>` | Takes one back |

## Coming from NGINX

| Command | Does |
|---|---|
| `limentin import <nginx.conf> <new config.toml>` | [Translates it](from-nginx.md), with a report |
| `limentin compare <old address> <new address> <requests>` | Sends the same requests to both, and lists the differences |
