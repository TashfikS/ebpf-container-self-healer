# Incident: selfheal-lab

- image: `selfheal-lab:latest`
- trigger: **new-process** (high) `/usr/bin/cat /etc/shadow`
- frozen after **30.5 ms**, evidence collected after 259.8 ms, isolated after 389.0 ms
- cgroup frozen: True  (thaw: `echo 0 > /sys/fs/cgroup/docker/d8751579063ec2e8406603983fb505a68754408c1ee2e297337f2365895c9d94/cgroup.freeze`)
- networks disconnected: selfheal-net

## Findings

- `low` new-file: `/tmp/*`
- `high` new-process: `/usr/bin/cat /etc/shadow`

## Processes at freeze time

| pid | ppid | state | command | tcp |
|---|---|---|---|---|
| 70128 | 70101 | S (sleeping) | `python3 -u /app/app.py` | 172.21.0.1:57190 ESTABLISHED |
| 71274 | 70128 | S (sleeping) | `/bin/sh -c ping -c 1 -W 1 127.0.0.1; cat /etc/shadow > /tmp/loot; sleep 2; pytho` | 172.21.0.1:57190 ESTABLISHED |
| 71277 | 71274 | S (sleeping) | `sleep 2` | 172.21.0.1:57190 ESTABLISHED |

## Filesystem changes (docker diff)

```
C /tmp
A /tmp/loot
C /usr
C /usr/local
C /usr/local/lib
C /usr/local/lib/python3.13
C /usr/local/lib/python3.13/__pycache__
A /usr/local/lib/python3.13/__pycache__/enum.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/stringprep.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/struct.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/weakref.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/copy.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/fnmatch.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/ipaddress.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/threading.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/_weakrefset.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/contextlib.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/datetime.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/operator.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/reprlib.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/base64.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/bz2.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/lzma.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/mimetypes.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/quopri.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/string.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/warnings.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/functools.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/ssl.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/subprocess.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/types.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/_compression.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/copyreg.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/keyword.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/locale.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/selectors.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/socketserver.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/shutil.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/signal.cpython-313.pyc
A /usr/local/lib/python3.13/__pycache__/socket.cpython-313.pyc
C /usr/local/lib/python3.13/urllib
C /usr/local/lib/python3.13/urllib/__pycache__
A /usr/local/lib/python3.13/urllib/__pycache__/__init__.cpython-313.pyc
A /usr/local/lib/python3.13/urllib/__pycache__/parse.cpython-313.pyc
C /usr/local/lib/python3.13/collections
C /usr/local/lib/python3.13/collections/__pycache__
A /usr/local/lib/python3.13/collections/__pycache__/__init__.cpython-313.pyc
C /usr/local/lib/python3.13/encodings
C /usr/local/lib/python3.13/encodings/__pycache__
A /usr/local/lib/python3.13/encodings/__pycache__/__init__.cpython-313.pyc
A /usr/local/lib/python3.13/encodings/__pycache__/aliases.cpython-313.pyc
A /usr/local/lib/python3.13/encodings/__pycache__/idna.cpython-313.pyc
A /usr/local/lib/python3.13/encodings/__pycache__/utf_8.cpython-313.pyc
C /usr/local/lib/python3.13/re
C /usr/local/lib/python3.13/re/__pycache__
A /usr/local/lib/python3.13/re/__pycache__/__init__.cpython-313.pyc
A /usr/local/lib/python3.13/re/__pycache__/_casefix.cpython-313.pyc
A /usr/local/lib/python3.13/re/__pycache__/_compiler.cpython-313.pyc
A /usr/local/lib/python3.13/re/__pycache__/_constants.cpython-313.pyc
A /usr/local/lib/python3.13/re/__pycache__/_parser.cpython-313.pyc
C /usr/local/lib/python3.13/http
C /usr/local/lib/python3.13/http/__pycache__
A /usr/local/lib/python3.13/http/__pycache__/server.cpython-313.pyc
A /usr/local/lib/python3.13/http/__pycache__/__init__.cpython-313.pyc
A /usr/local/lib/python3.13/http/__pycache__/client.cpython-313.pyc
C /usr/local/lib/python3.13/html
C /usr/local/lib/python3.13/html/__pycache__
A /usr/local/lib/python3.13/html/__pycache__/__init__.cpython-313.pyc
A /usr/local/lib/python3.13/html/__pycache__/entities.cpython-313.pyc
C /usr/local/lib/python3.13/email
C /usr/local/lib/python3.13/email/__pycache__
A /usr/local/lib/python3.13/email/__pycache__/quoprimime.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/_parseaddr.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/errors.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/charset.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/iterators.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/__init__.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/_encoded_words.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/encoders.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/header.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/message.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/parser.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/utils.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/_policybase.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/base64mime.cpython-313.pyc
A /usr/local/lib/python3.13/email/__pycache__/feedparser.cpython-313.pyc
```
