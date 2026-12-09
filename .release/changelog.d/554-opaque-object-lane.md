- Add the opaque vault object lane on the device listener for linked servers: PUT, GET (one byte range, If-Range on
  the BLAKE2b-256 ETag) and HEAD of /peer/opaque/<vault uid>/o/<object id> and /peer/opaque/<vault uid>/m/<generation>;
  the key owner is the caller's peer row, every other caller, unknown uid or non-opaque vault gets the same 404
  not_found; uploads stream into the store's staging behind Expect: 100-continue; busy answers 503 with Retry-After;
  not used by anything yet (#554).
- Add peer::opaque client functions (put object, put generation, head, ranged get with resume) behind a transport
  seam, with typed results mapped from one status table shared with the host (#554).
- Add owner-checked opaque store reads as open files (openObject, openGeneration), find by vault uid, and the
  pre-body generation check the lane answers from (#554).
