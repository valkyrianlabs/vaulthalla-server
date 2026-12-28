- share_transfer (migration 219) records each download through a link or package: bytes sent by range, speed, state, why it stopped (#673)
- share.transfer.list, share.transfer.notices and the event share.transfer.noticed; `transfers` and `notify` on ShareLink and Package;
  capability share.transfers (#673)
- Audit actions share.transfer.started, .resumed, .interrupted and .complete, with the bytes sent (#673)
- max_downloads: a range request goes on with a download only within limits (`Tracker::goesOn`): what is sent twice is counted, and
  another visitor has to begin about where it stopped (#673)
- web: the latest download of each link and gift, all of them on request, and advice on the recipient's page (#673)
