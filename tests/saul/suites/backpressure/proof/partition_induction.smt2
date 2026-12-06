; A deterministic per-octet parser carries its partial line/chunk state across
; deliveries. Observables include the cursor and the exact output byte sequence.
; Prove run(s, xs ++ ys) = run(run(s, xs), ys) by induction on xs.
(define-sort Byte () (_ BitVec 8))
(declare-datatypes () ((Wire empty (cons (first Byte) (rest Wire)))))
(declare-sort ParserState 0)
(declare-datatypes () ((State (state (parser ParserState) (terminal Bool)
                                    (offset Int) (decoded (Seq Byte))))))
(declare-fun transition (State Byte) State)
(define-fun step ((s State) (b Byte)) State
  (ite (terminal s) s (transition s b)))
(define-fun-rec run ((s State) (xs Wire)) State
  (ite ((_ is empty) xs) s (run (step s (first xs)) (rest xs))))
(define-fun-rec append-wire ((xs Wire) (ys Wire)) Wire
  (ite ((_ is empty) xs) ys (cons (first xs) (append-wire (rest xs) ys))))
(declare-const s State)
(declare-const b Byte)
(declare-const xs Wire)
(declare-const ys Wire)
; Empty prefix.
(push)
(assert (distinct (run s (append-wire empty ys)) (run (run s empty) ys)))
(check-sat)
(pop)
; Induction hypothesis for the smaller list, instantiated at the next state.
(push)
(assert (= (run (step s b) (append-wire xs ys)) (run (run (step s b) xs) ys)))
(assert (distinct (run s (append-wire (cons b xs) ys)) (run (run s (cons b xs)) ys)))
(check-sat)
(pop)
; A terminal parser preserves every observation through an arbitrary suffix.
; Base case follows by reduction of run on empty. Check the inductive step.
(push)
(assert (terminal s))
(assert (= (run s xs) s))
(assert (distinct (run s (cons b xs)) s))
(check-sat)
(pop)
