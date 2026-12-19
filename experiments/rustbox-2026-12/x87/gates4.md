* **C1** with `inst-next` passes on the 17 other streams, every run at most 0.96 (mixed 0.89–0.96, branch32 0.91–0.95, floating32 0.91–0.95, compiler32 0.90–0.94), and straddles on `floating64`: 1.00–1.05 → 0.96–1.03 in the standing, 0.997 (0.956–1.027) in step 7's pairs. With the facade's `stream`, `floating64` passes at 0.91–0.97, `compiler32` at 0.96–0.99, and `floating32` stays at 1.01–1.03.
* **C2** passes on every stream, `floating64` at 0.96–1.03 times iced.
* **C3** with `lengths` passes on all 18 streams at 0.72 at most (mixed 0.67–0.72); `floating64` 0.64–0.69.
* **The tenth round's long-mode records** run at their times of `9e19e18` or faster: backend 10.07 → 9.99, holdout 9.94 → 9.87, sse 5.26 → 5.20, evex 5.67 → 5.62, mixed 4.14 → 4.13 ns.
* **C6** reads what it read at `9e19e18`: no C row was re-run.
