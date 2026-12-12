## Linked servers

Linked servers can announce where a signed price catalog is available. Settings → Service discovery lets you
limit how far announcements travel and how far away a source may be. Both limits default to three links.
Set the accepted distance to one for direct neighbors only. Set both limits to zero to turn discovery off.

An announcement shares the publisher key ID, distance, hop limit and remaining lifetime. It grants no access.
This change does not fetch catalogs over links or change the prices used for estimates.
