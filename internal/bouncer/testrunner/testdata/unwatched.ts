import { defineFilter, ask, deny, requestClaim } from "bouncer";

// Asks with unwatched: "retry" for /merge, requests a claim the same way
// for /claim, and asks without opting in for /plain.
export default defineFilter({
  async onRequest(req, next) {
    if (req.path === "/merge") {
      return (await ask("Merge it?", { unwatched: "retry" })) ? next(req) : deny("merge refused");
    }
    if (req.path === "/claim") {
      return (await requestClaim("repository", "g/p", "Use g/p?", { unwatched: "retry" })) ? next(req) : deny("out of scope");
    }
    if (req.path === "/plain") return (await ask("Plain?")) ? next(req) : deny("plain refused");
    return next(req);
  },
});
