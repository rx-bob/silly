; Run of equal-phase payload bytes before the fixed or chunk boundary.
; pos and out are absolute wire and decoded offsets. The octet observed at
; an arbitrary decoded position proves extensional equality of the outputs.
(set-logic QF_AUFLIA)
(declare-const pos Int)
(declare-const out Int)
(declare-const remaining Int)
(declare-const wire (Array Int Int))
(declare-const original (Array Int Int))
(declare-const observed Int)
(declare-const i Int)
(assert (and (>= pos 0) (>= out 0) (> remaining 0)))
(define-fun emitted ((n Int)) Int
  (ite (and (<= out observed) (< observed (+ out n)))
       (select wire (+ pos (- observed out)))
       (select original observed)))
; Induction base. No output before the first byte.
(push)
(assert (distinct (emitted 0) (select original observed)))
(check-sat)
(pop)
; One serial data step adds precisely its input byte; previous output survives.
(push)
(assert (and (<= 0 i) (< i remaining)))
(assert (distinct (emitted (+ i 1))
                  (ite (= observed (+ out i)) (select wire (+ pos i)) (emitted i))))
(check-sat)
(pop)
; Two partial bulk steps telescope. A bound equal to remaining ends the
; data phase exactly once, in the second part (or at the end of the first).
(declare-const a Int)
(declare-const b Int)
(assert (and (>= a 0) (>= b 0) (<= (+ a b) remaining)))
(push)
(assert (or (distinct (- (- remaining a) b) (- remaining (+ a b)))
            (distinct (+ (+ pos a) b) (+ pos (+ a b)))
            (distinct (+ (+ out a) b) (+ out (+ a b)))
            (distinct (= b (- remaining a)) (= (+ a b) remaining))))
(check-sat)
(pop)

; The constructor and metadata decoder admit a data phase only when the
; remaining run fits the configured decoded-byte limit. CBMC establishes
; these exact post-counter expressions without signed overflow.
(declare-const limit Int)
(push)
(assert (and (>= limit 0) (<= limit 9223372036854775807)
             (<= remaining (- limit out)) (> i 0) (<= i remaining)))
(assert (or (> (+ out i) limit) (< (- remaining i) 0)
            (> (- remaining i) (- limit (+ out i)))))
(check-sat)
(pop)
