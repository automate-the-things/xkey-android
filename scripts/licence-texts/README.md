# Licence texts

`scripts/notices.sh` refers to one of these texts when a part of the app, or a work
inside a part, is under that licence and packs no text of it. The name of a file is
the SPDX id.

| File | Source |
| --- | --- |
| `Apache-2.0.txt` | `META-INF/LICENSE` in `com.google.guava:guava:33.7.2-android`, the text the Apache Software Foundation publishes at <https://www.apache.org/licenses/LICENSE-2.0.txt> |
| `BSD-3-Clause.txt` | `LICENSE.txt` in `androidx.datastore:datastore-preferences-external-protobuf:1.3.0`. It names no copyright holder; <https://spdx.org/licenses/BSD-3-Clause.html> describes the licence |
| `MPL-2.0.txt` | `licenses/MPL-2.0.txt` in `org.cyclonedx:cyclonedx-core-java:13.4.0`, the text Mozilla publishes at <https://www.mozilla.org/MPL/2.0/> |

## Known texts

`known.tsv` lists the SHA-256 of every licence text the notices may hold, with its
SPDX id and where it is from. `scripts/notices.sh` and `scripts/licence-check.sh`
both refuse a text that is not in the list, or that is listed under another licence.
To take a new text, read it in full against the licence's published text, then add
its line.

## Works inside a part

`embedded.tsv` names the works that a part of the app carries and its own licence
does not cover: the part and its version, the work, the licence, the address of its
source, and the file in `embedded/` with its notice. Another version of the part
stops both scripts until somebody looks at the new version and changes the line.

| File | Source |
| --- | --- |
| `embedded/public-suffix-list.txt` | The header of `mozilla/public-suffix-list.txt` in `org.apache.httpcomponents:httpclient:4.5.14`. The list in `okhttp-android` is packed in a form without its comments |

`missing` in place of a file means that the work's copyright notice is not in the
repository yet. Both scripts say so each time they run. This is so for libyuv: its
notice is the file `LICENSE` at <https://chromium.googlesource.com/libyuv/libyuv>.
To add it, save that file as `embedded/libyuv.txt`, name it in `embedded.tsv` and run
`make notices`.
