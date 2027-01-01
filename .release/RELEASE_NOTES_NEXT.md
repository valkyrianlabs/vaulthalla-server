<!--
vl-release staged release notes: the user-facing story of the NEXT release.
Maintained continuously while working; `vlr prepare` promotes it into the release notes
history (and the GitHub release) and resets this file to this template.

Format: the first line is "# <release title>" WITHOUT a version number (vlr adds it).
Everything after the title is the Markdown release body. Describe the resulting behavior
for users and operators; keep it representative of what actually ships.

Parallel changes: add a file per change to .release/notes.d/ (and .release/changelog.d/)
instead of editing this file; `vlr prepare` appends them below this body. The title here
is still required; the body may then be empty.
-->
# Settings in groups, health warnings that mean something, and Vaulthalla's own icons

The web console's Settings page is no longer one long list: it has six groups, a search over every setting, and a review of
your changes before they are saved. Health stops warning about how it measured and warns about what is wrong. And the
console now draws its own icons.
