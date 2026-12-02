# RQ1 - metric reconciliation (plan.md 4.2)

The SAME ModSecurity default run, scored the different ways people publish. The
headline 'error' number swings wildly with the definition and the benign dataset -
which is exactly why published figures range so widely. Figure 1 is the picture.

| Metric (same run) | Value |
|---|---|
| Detection rate (TPR) | 89.63% |
| False Positive Rate (FP/(FP+TN)) | 1.47% |
| False Discovery Rate (FP/(FP+TP)) | 4.37% |
| Precision (TP/(TP+FP)) | 95.63% |
| Accuracy ((TP+TN)/all) | 96.19% |

Confusion: TP 2689  FP 123  TN 8265  FN 311  errors 0 (n=11388).

## FPR vs FDR - the headline swing

On this run, the FPR is **1.47%** but the FDR is **4.37%**: the same false positives, two very different numbers. Accuracy on the imbalanced corpus reads **96.19%**, flattering the engine further.

## Same engine, different benign set -> different FPR

| Benign source | FPR % |
|---|---|
| csic2010-benign | 0.020% |
| handauthored | 18.041% |
| nasa-benign | 1.733% |
