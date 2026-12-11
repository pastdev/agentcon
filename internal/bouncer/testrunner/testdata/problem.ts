import { defineFilter, deny } from "bouncer";

// Denies /approval with a typed problem, /plain with a plain denial, and
// allows everything else.
export default defineFilter({
  onRequest(req, next) {
    if (req.path === "/approval") {
      return deny("needs approval", {
        status: 428,
        type: "https://example.com/problems/approval",
        title: "Approval available on retry",
        extensions: { retry_header: "X-Ask", reasons: ["a", "b"], count: 2 },
      });
    }
    if (req.path === "/plain") return deny("no");
    return next(req);
  },
});
