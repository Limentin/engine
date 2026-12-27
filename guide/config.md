# Change the config

The config is one file in [TOML](https://toml.io), `/etc/limentin/limentin.toml`. It says what should be, not how to get there: the order of the parts doesn't matter, only the order of routes with patterns and of rules.

## From a change to a gateway that uses it

```bash
sudo limentin check /etc/limentin/limentin.toml   # is it good? Changes nothing
sudo limentin reload                              # use it
```

- **A reload checks first.** If anything is wrong, such as an unknown word, a pool that nobody defined or a certificate that doesn't fit its key, all stays as it was, and the message says where the mistake is.
- **A reload takes nothing away from clients.** Requests that run finish with the config they began with. Counters, sessions, the health of servers and open connections stay.
- **Two things wait for the next start:** another `[admin] socket`, and options of an address that is open already. The answer to `reload` says so.

An editor that knows JSON Schema completes names and shows what they mean. The first line of the installed config tells it where the schema is. `limentin schema` writes it, and [Every option](options/README.md) is the same for people.

## Begin with a template

```bash
limentin new                                       # lists them
limentin new api api.toml host=api.example.com to=10.0.0.1:8080 contact=you@example.com
```

Each template is a whole config with comments: a site, files, PHP, an API with keys, a sign-in for people, TCP, AI models, a way out for your own programs, and a console for a team.

## Go back

The gateway remembers the last 50 configs until it stops.

```bash
sudo limentin history
sudo limentin return 7
```

## One change, without the file

Some things can't wait for an editor:

```bash
sudo limentin server app 10.0.0.2:80 drain         # nothing new goes there
sudo limentin server app 10.0.0.2:80 enabled
sudo limentin table moved /team /about/people      # one entry of a table
sudo limentin purge pages --all                    # empty a cache
```

These changes, and those made with [the console or the API](console-and-api.md), last until the next start or reload. `sudo limentin save` writes the config that is in use into the file, with its comments. Entries of tables last until the config is loaded again.

## Files that the config names

The gateway runs as the user `limentin`, so files with secrets have to belong to it:

```bash
sudo install --owner limentin --group limentin --mode 600 secret.txt /etc/limentin/secret
```

Certificates, lists of keys and passwords are noticed when they change, without a reload.

## A new version of the program

Install the new package. The new program takes over the open addresses and everything that the old one knows, so no request is lost, and the old one ends when its clients are done. With an archive instead of a package, replace the file and run `sudo limentin upgrade`.
