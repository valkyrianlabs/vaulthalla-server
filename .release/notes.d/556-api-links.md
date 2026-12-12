## Linked servers

Choose **API only – low trust** to exchange signed prices with another server. When two active scrapers
share a neighbor, Linked servers can suggest a direct link. Choose **Introductions** on a neighbor's row
to let it share your device address with its other scrapers. This is off by default.

A super admin can print the local price bot’s public verification key with `vh peer publisher-key`.
Both operators compare a code before linking. To enable vault sharing later, choose **Upgrade** and
compare a fresh code. Existing links keep full trust. Each vault still needs its own grant.
