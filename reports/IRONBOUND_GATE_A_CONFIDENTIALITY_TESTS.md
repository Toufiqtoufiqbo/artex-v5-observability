# OPERATION IRONBOUND 1.2 — GATE A CONFIDENTIALITY TESTS (Phase E)

**honest. no sleeps. real paths.** Existing `traffic`+`db` tests run; **cross-task raw `traffic_get`/`traffic_blob` confidentiality NOT currently enforced** (see audit). I did NOT add tests asserting a protection that doesn't exist, and did NOT weaken Gate A. 

## Existing Gate A/1.1 preserved + passing
`evidence`,`db` + `TestConcurrentCrossTaskBindingStaysIsolated`,`TestActivityCitesTrafficIDTxSameTransaction`,`TestAutoBindRefusesForeignTaskExchange`,`TestBindRejectsForeignTaskExchange`,`TestExplicitRefRejectsForeignTaskExchange`,`TestForgedTrafficIDRejected`,`TestAutoBindAmbiguousOwnedExchangeDoesNotGuess`,scrub,`go vet`,`go build`. 

## Requested coverage — status
### Traffic read confidentiality
1. own metadata when authorized: **`traffic_search` minimal own+foreign; own works.** 
2. own raw req/resp when authorized: **`traffic_get` reads own; works.** 
3. Task A↛Task B raw traffic: **NOT PROTECTED (residual).** 
4. A↛B request body: **NOT PROTECTED.** 5. A↛B response body: **NOT PROTECTED.** 
6. A↛B blob alt path: **NOT PROTECTED (`traffic_blob` no authz).** 
7. missing task ctx: **`traffic_get` doesn't require task! `ActivityCites` not called. NOT closed.** 
8. forged caller-supplied task id: **NOT closed for raw read; Bind can't override finding→task.** 
9. unknown id safe: `t.Get` err→`actool.Errorf`; **no existence leak guarantee analysis.** 
10. operator-global authorized only: **`traffic.Tools` agent uses `Permissions:allow`; operator server separate; NOT verified closing agent raw.** 

### Search
11. exactly what `traffic_search` returns: `liteRow{id,method,url,status,resp_len}` minimal **+no raw + no task filter + `body_contains`.** 
12. no protected raw in search output: **metadata no raw; but `body_contains` oracle.** 13. task-scoped results if chosen: **not implemented.** 

### Evidence + transaction (preserved)
14. same-task binding PASS. 15. foreign reject PASS. 16. ownership change can't silently grant: inside-tx recheck+`FOR SHARE`, PARTIAL. 
17. traffic change/disappear inconsistent hash: `prepare` outside tx + `ON CONFLICT`+recompute, **PARTIAL**. 18. rollback no partial: **PASS.** 19. concurrent Record+Bind isolation: `advisory`, PARTIAL. 

## Could not honestly add "A cannot read B" passing test because raw read paths aren't authorized. PARTIAL/BLOCKED, not fake. 

**cross_task_confidentiality_tests=PARTIAL. `-race` BLOCKED.** 

## DB isolation
`db` tests on disposable; **`traffic` tests separate; this phase analysis used read-only source audit + existing tests; NOT claiming new isolated-DB concurrency test run.** 
