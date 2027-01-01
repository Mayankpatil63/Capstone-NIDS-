import React, { useMemo, useState } from "react";
import { Pressable, Text, View, useWindowDimensions } from "react-native";
import { useQuery } from "@tanstack/react-query";
import Svg, { Circle, Line, Path, Text as SvgText } from "react-native-svg";
import { BarChart3, ChevronDown, ChevronUp, Database, Grid } from "lucide-react-native";
import { CountUpText, useTabFocusReplay } from "@/components/CountUpText";
import { fetchDatasetBenchmarks, fetchDatasetCatalog, fetchTrainingHistory } from "@/lib/api";
import { formatCompactNumber, formatPercent } from "@/lib/format";
import { SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { DatasetBenchmarkEntry, ModelMetrics, TrainingHistoryEntry } from "@/types/nids";

interface ArchitectureModelDiagnosticsProps {
  metrics?: ModelMetrics;
  isFocused: boolean;
}

function buildPolylinePath(points: { x: number; y: number }[]): string {
  if (points.length === 0) return "";
  return points
    .map((pt, idx) => `${idx === 0 ? "M" : "L"} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
    .join(" ");
}

function TrainingCurvesChart({ entries }: { entries: TrainingHistoryEntry[] }) {
  const ordered = useMemo(() => {
    const copy = [...entries];
    copy.sort((a, b) => (a.round !== b.round ? a.round - b.round : a.epoch - b.epoch));
    return copy;
  }, [entries]);

  if (ordered.length === 0) {
    return (
      <View style={SURFACE_NESTED_STYLE} className="mt-3 border p-3.5">
        <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
          No training history recorded yet. Trigger a model retrain to populate epoch curves.
        </Text>
      </View>
    );
  }

  const W = 540;
  const H = 170;
  const padL = 36;
  const padR = 14;
  const padT = 16;
  const padB = 24;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxLoss = Math.max(1.0, ...ordered.map((e) => e.train_loss));

  const mapPoint = (idx: number, val01: number) => {
    const x =
      ordered.length === 1
        ? padL + plotW / 2
        : padL + (idx / (ordered.length - 1)) * plotW;
    const clamped = Math.min(1, Math.max(0, val01));
    const y = padT + (1 - clamped) * plotH;
    return { x, y };
  };

  const accPts = ordered.map((e, i) => mapPoint(i, e.val_acc));
  const f1Pts = ordered.map((e, i) => mapPoint(i, e.val_f1));
  const lossPts = ordered.map((e, i) => mapPoint(i, Math.min(1, e.train_loss / maxLoss)));

  const latest = ordered[ordered.length - 1];
  const bestF1 = Math.max(...ordered.map((e) => e.val_f1));

  return (
    <View style={SURFACE_NESTED_STYLE} className="mt-3 border p-3.5">
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <Text
          className="font-mono text-[10px] font-bold uppercase"
          style={{ color: "#B3B3B3", letterSpacing: 1.0 }}
        >
          1D-CNN Validation &amp; Loss ({ordered.length} ep)
        </Text>
        <View className="flex-row items-center gap-3">
          <Text className="font-mono text-[10px] font-bold" style={{ color: "#E6C280" }}>
            Best F1: {formatPercent(bestF1)}
          </Text>
          <Text className="font-mono text-[10px] font-bold text-white">
            Acc: {formatPercent(latest.val_acc)}
          </Text>
          <Text className="font-mono text-[10px] font-bold" style={{ color: "#FCA5A5" }}>
            Loss: {latest.train_loss.toFixed(4)}
          </Text>
        </View>
      </View>

      <View
        className="mt-2 overflow-hidden p-1"
        style={{ backgroundColor: "#050505", borderRadius: 4 }}
      >
        <Svg viewBox={`0 0 ${W} ${H}`} width="100%" height={155}>
          {[0, 0.5, 1].map((tick) => {
            const y = padT + (1 - tick) * plotH;
            return (
              <React.Fragment key={tick}>
                <Line
                  x1={padL}
                  y1={y}
                  x2={W - padR}
                  y2={y}
                  stroke="rgba(255,255,255,0.10)"
                  strokeWidth={1}
                  strokeDasharray="3 4"
                />
                <SvgText x={4} y={y + 3} fill="#8A8A8A" fontSize={9}>
                  {Math.round(tick * 100)}%
                </SvgText>
              </React.Fragment>
            );
          })}

          <Path d={buildPolylinePath(accPts)} stroke="#FFFFFF" strokeWidth={2} fill="none" />
          <Path d={buildPolylinePath(f1Pts)} stroke="#E6C280" strokeWidth={2} fill="none" />
          <Path
            d={buildPolylinePath(lossPts)}
            stroke="#EF4444"
            strokeWidth={1.6}
            strokeDasharray="4 3"
            fill="none"
          />

          {accPts.length > 0 ? (
            <>
              <Circle
                cx={accPts[accPts.length - 1].x}
                cy={accPts[accPts.length - 1].y}
                r={3.2}
                fill="#FFFFFF"
              />
              <Circle
                cx={f1Pts[f1Pts.length - 1].x}
                cy={f1Pts[f1Pts.length - 1].y}
                r={3.2}
                fill="#E6C280"
              />
            </>
          ) : null}

          <SvgText x={padL} y={H - 5} fill="#8A8A8A" fontSize={9}>
            Ep {ordered[0].epoch}
          </SvgText>
          <SvgText x={W - padR - 36} y={H - 5} fill="#8A8A8A" fontSize={9}>
            Ep {latest.epoch}
          </SvgText>
        </Svg>
      </View>

      <View className="mt-2 flex-row flex-wrap items-center gap-4">
        <Text className="font-mono text-[10px] text-white">— Val Accuracy</Text>
        <Text className="font-mono text-[10px]" style={{ color: "#E6C280" }}>— Val Macro-F1</Text>
        <Text className="font-mono text-[10px]" style={{ color: "#FCA5A5" }}>
          -- Scaled Train Loss (max {maxLoss.toFixed(2)})
        </Text>
      </View>
    </View>
  );
}

export default function ArchitectureModelDiagnostics({
  metrics,
  isFocused,
}: ArchitectureModelDiagnosticsProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 920;
  const [showCatalog, setShowCatalog] = useState(false);
  const [showBenchmarks, setShowBenchmarks] = useState(true);

  const benchmarksQuery = useQuery({
    queryKey: ["dataset-benchmarks"],
    queryFn: fetchDatasetBenchmarks,
    enabled: isFocused,
    refetchInterval: 30000,
  });

  const benchmarkItems: DatasetBenchmarkEntry[] = benchmarksQuery.data?.items ?? [];
  const modernCount = benchmarksQuery.data?.modern_count ?? 0;

  const historyQuery = useQuery({
    queryKey: ["training-history"],
    queryFn: () => fetchTrainingHistory(40),
    staleTime: 30000,
    enabled: isFocused,
  });

  const catalogQuery = useQuery({
    queryKey: ["dataset-catalog"],
    queryFn: fetchDatasetCatalog,
    staleTime: 60000,
    enabled: isFocused,
  });

  const cm = metrics?.confusion_matrix;
  const replayKey = useTabFocusReplay(isFocused);
  const historyItems = historyQuery.data?.items ?? [];
  const catalogItems = catalogQuery.data?.items ?? [];

  return (
    <View style={SURFACE_CARD_STYLE} className="soc-glass border p-4">
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2">
          <BarChart3 size={16} color="#FFFFFF" />
          <Text className="font-display text-[15px] font-bold text-white">
            Model Confusion Matrix &amp; Training Diagnostics
          </Text>
        </View>
        {metrics ? (
          <View className="flex-row flex-wrap items-center gap-3">
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#E6C280" }}>
              Precision:{" "}
              {metrics.precision !== undefined ? (
                <CountUpText value={metrics.precision} format={formatPercent} replayKey={replayKey} durationMs={1050} />
              ) : (
                "N/A"
              )}
            </Text>
            <Text className="font-mono text-[11px] font-bold text-white">
              Recall:{" "}
              {metrics.recall !== undefined ? (
                <CountUpText value={metrics.recall} format={formatPercent} replayKey={replayKey} durationMs={1050} />
              ) : (
                "N/A"
              )}
            </Text>
            <Text className="font-mono text-[11px] font-bold" style={{ color: "#B3B3B3" }}>
              Val FPR:{" "}
              {metrics.false_positive_rate !== undefined ? (
                <CountUpText value={metrics.false_positive_rate} format={formatPercent} replayKey={replayKey} durationMs={1050} />
              ) : (
                "N/A"
              )}
            </Text>
            {metrics.holdout_false_positive_rate !== undefined ? (
              <Text className="font-mono text-[11px] font-bold" style={{ color: "#FCA5A5" }}>
                Holdout FPR:{" "}
                <CountUpText value={metrics.holdout_false_positive_rate} format={formatPercent} replayKey={replayKey} durationMs={1050} />
              </Text>
            ) : null}
          </View>
        ) : null}
      </View>

      <View className={isWide ? "mt-2 flex-row gap-3.5" : "mt-2 gap-3.5"}>
        <View
          style={{
            flex: isWide ? 1 : undefined,
            ...SURFACE_NESTED_STYLE,
          }}
          className="mt-3 border p-3.5"
        >
          <View className="flex-row items-center gap-2">
            <Grid size={13} color="#E6C280" />
            <Text
              className="font-mono text-[10px] font-bold uppercase"
              style={{ color: "#B3B3B3", letterSpacing: 1.0 }}
            >
              Validation Confusion Matrix (Rows = Actual, Cols = Pred)
            </Text>
          </View>

          {cm && cm.labels.length > 0 && cm.matrix.length > 0 ? (
            <View className="mt-3 gap-1.5">
              <View className="flex-row items-center gap-1">
                <View className="w-16" />
                {cm.labels.map((lbl) => (
                  <View key={lbl} className="flex-1 items-center">
                    <Text className="font-mono text-[10px] font-bold" style={{ color: "#8A8A8A" }}>
                      {lbl}
                    </Text>
                  </View>
                ))}
              </View>

              {cm.matrix.map((row, rIdx) => {
                const rowSum = Math.max(1, row.reduce((acc, v) => acc + v, 0));
                return (
                  <View key={cm.labels[rIdx] ?? rIdx} className="flex-row items-center gap-1">
                    <View className="w-16">
                      <Text className="font-mono text-[10px] font-bold" style={{ color: "#B3B3B3" }}>
                        {cm.labels[rIdx] ?? rIdx}
                      </Text>
                    </View>
                    {row.map((val, cIdx) => {
                      const ratio = val / rowSum;
                      const isDiag = rIdx === cIdx;
                      const bg = isDiag
                        ? `rgba(230, 194, 128, ${(0.12 + ratio * 0.36).toFixed(2)})`
                        : val > 0
                          ? `rgba(239, 68, 68, ${(0.10 + ratio * 0.38).toFixed(2)})`
                          : "rgba(12, 12, 12, 0.9)";
                      return (
                        <View
                          key={`${rIdx}-${cIdx}`}
                          className="flex-1 items-center justify-center border py-1.5"
                          style={{
                            borderRadius: 3,
                            borderColor: "rgba(255,255,255,0.08)",
                            backgroundColor: bg,
                          }}
                        >
                          <CountUpText
                            value={val}
                            format={formatCompactNumber}
                            replayKey={replayKey}
                            durationMs={900}
                            className="font-mono text-[10px] font-bold"
                            style={{
                              color: isDiag ? "#F3D9A4" : val > 0 ? "#FCA5A5" : "#555555",
                            }}
                          />
                        </View>
                      );
                    })}
                  </View>
                );
              })}
            </View>
          ) : (
            <Text className="mt-3 text-[12px]" style={{ color: "#8A8A8A" }}>
              Confusion matrix not found in current model metrics.
            </Text>
          )}
        </View>

        <View style={{ flex: isWide ? 1.15 : undefined }}>
          <TrainingCurvesChart entries={historyItems} />
        </View>
      </View>

      <View className="mt-3.5">
        <Pressable
          onPress={() => setShowBenchmarks((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showBenchmarks }}
          style={SURFACE_NESTED_STYLE}
          className="flex-row items-center justify-between border px-3.5 py-2.5"
        >
          <View className="flex-row items-center gap-2">
            <BarChart3 size={14} color="#E6C280" />
            <Text className="font-mono text-[11px] font-bold uppercase text-white">
              Dataset Benchmark Comparison ({benchmarkItems.length})
            </Text>
          </View>
          <View className="flex-row items-center gap-1.5">
            <Text className="font-mono text-[11px]" style={{ color: "#B3B3B3" }}>
              {showBenchmarks ? "Hide" : "Compare"}
            </Text>
            {showBenchmarks ? (
              <ChevronUp size={14} color="#FFFFFF" />
            ) : (
              <ChevronDown size={14} color="#8A8A8A" />
            )}
          </View>
        </Pressable>

        {showBenchmarks ? (
          <View
            className="mt-2 border p-3"
            style={{
              backgroundColor: "#0A0A0A",
              borderColor: "rgba(255, 255, 255, 0.12)",
              borderRadius: 4,
              gap: 8,
            }}
          >
            {benchmarkItems.length === 0 ? (
              <Text className="text-[12px]" style={{ color: "#8A8A8A" }}>
                No saved benchmark JSON artifacts found yet.
              </Text>
            ) : (
              <View style={{ gap: 4 }}>
                <View
                  className="flex-row items-center px-2 py-1.5"
                  style={{ borderBottomWidth: 1, borderBottomColor: "rgba(255,255,255,0.10)" }}
                >
                  <Text
                    className="font-mono text-[10px] font-bold uppercase"
                    style={{ flex: 1.9, color: "#8A8A8A", letterSpacing: 0.7 }}
                  >
                    Dataset
                  </Text>
                  <Text className="font-mono text-[10px] font-bold uppercase text-right" style={{ flex: 0.7, color: "#8A8A8A" }}>
                    Acc
                  </Text>
                  <Text className="font-mono text-[10px] font-bold uppercase text-right" style={{ flex: 0.7, color: "#8A8A8A" }}>
                    F1
                  </Text>
                  <Text className="font-mono text-[10px] font-bold uppercase text-right" style={{ flex: 0.7, color: "#8A8A8A" }}>
                    AUC
                  </Text>
                  <Text className="font-mono text-[10px] font-bold uppercase text-right" style={{ flex: 0.7, color: "#8A8A8A" }}>
                    FPR
                  </Text>
                  {isWide ? (
                    <Text className="font-mono text-[10px] font-bold uppercase text-right" style={{ flex: 0.8, color: "#8A8A8A" }}>
                      Samples
                    </Text>
                  ) : null}
                </View>

                {benchmarkItems.map((row) => {
                  const fprVal = row.false_positive_rate;
                  const fprColor =
                    typeof fprVal === "number" && fprVal > 0.05
                      ? "#FCA5A5"
                      : typeof fprVal === "number" && fprVal > 0.02
                        ? "#F3D9A4"
                        : "#FFFFFF";
                  return (
                    <View
                      key={row.id}
                      className="flex-row items-center border px-2 py-2"
                      style={{
                        borderRadius: 4,
                        borderColor: row.is_live_model
                          ? "rgba(230, 194, 128, 0.28)"
                          : "rgba(255, 255, 255, 0.08)",
                        backgroundColor: row.is_live_model ? "#12100C" : "#101010",
                      }}
                    >
                      <View style={{ flex: 1.9, paddingRight: 8 }}>
                        <Text className="text-[12px] font-semibold text-white" numberOfLines={1}>
                          {row.dataset_name}
                        </Text>
                        <Text className="font-mono text-[9px]" style={{ color: "#8A8A8A" }} numberOfLines={1}>
                          {row.model_family ?? row.schema.toUpperCase()}
                          {row.is_live_model ? " · LIVE" : " · BENCHMARK"}
                        </Text>
                      </View>
                      {typeof row.binary_accuracy === "number" ? (
                        <CountUpText
                          value={row.binary_accuracy}
                          format={formatPercent}
                          replayKey={replayKey}
                          durationMs={1050}
                          className="font-mono text-[11px] font-bold text-right"
                          style={{ flex: 0.7, color: "#FFFFFF", fontVariant: ["tabular-nums"] }}
                        />
                      ) : (
                        <Text className="font-mono text-[11px] font-bold text-right" style={{ flex: 0.7, color: "#FFFFFF" }}>—</Text>
                      )}
                      {typeof row.multiclass_f1 === "number" ? (
                        <CountUpText
                          value={row.multiclass_f1}
                          format={formatPercent}
                          replayKey={replayKey}
                          durationMs={1050}
                          className="font-mono text-[11px] font-semibold text-right"
                          style={{ flex: 0.7, color: "#E6C280", fontVariant: ["tabular-nums"] }}
                        />
                      ) : (
                        <Text className="font-mono text-[11px] font-semibold text-right" style={{ flex: 0.7, color: "#E6C280" }}>—</Text>
                      )}
                      {typeof row.roc_auc === "number" ? (
                        <CountUpText
                          value={row.roc_auc}
                          format={(n) => n.toFixed(3)}
                          replayKey={replayKey}
                          durationMs={1050}
                          className="font-mono text-[11px] font-semibold text-right"
                          style={{ flex: 0.7, color: "#E5E5E5", fontVariant: ["tabular-nums"] }}
                        />
                      ) : (
                        <Text className="font-mono text-[11px] font-semibold text-right" style={{ flex: 0.7, color: "#E5E5E5" }}>—</Text>
                      )}
                      {typeof fprVal === "number" ? (
                        <CountUpText
                          value={fprVal}
                          format={formatPercent}
                          replayKey={replayKey}
                          durationMs={1050}
                          className="font-mono text-[11px] font-semibold text-right"
                          style={{ flex: 0.7, color: fprColor, fontVariant: ["tabular-nums"] }}
                        />
                      ) : (
                        <Text className="font-mono text-[11px] font-semibold text-right" style={{ flex: 0.7, color: fprColor }}>—</Text>
                      )}
                      {isWide ? (
                        typeof row.test_samples === "number" ? (
                          <CountUpText
                            value={row.test_samples}
                            format={formatCompactNumber}
                            replayKey={replayKey}
                            durationMs={1050}
                            className="font-mono text-[11px] text-right"
                            style={{ flex: 0.8, color: "#B3B3B3", fontVariant: ["tabular-nums"] }}
                          />
                        ) : (
                          <Text className="font-mono text-[11px] text-right" style={{ flex: 0.8, color: "#B3B3B3" }}>—</Text>
                        )
                      ) : null}
                    </View>
                  );
                })}
              </View>
            )}

            {modernCount === 0 ? (
              <Text className="font-mono text-[10px] leading-4" style={{ color: "#8A8A8A" }}>
                Metrics above are pulled verbatim from saved JSON artifacts. To add a UNSW-NB15 or
                CIC-IDS-2017 comparison without altering live NSL-KDD scoring, run:{" "}
                <Text style={{ color: "#E6C280" }}>
                  python -m backend.ml.benchmark --name UNSW-NB15 --csv &lt;path.csv&gt;
                </Text>
              </Text>
            ) : null}
          </View>
        ) : null}
      </View>

      <View className="mt-3.5">
        <Pressable
          onPress={() => setShowCatalog((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showCatalog }}
          style={SURFACE_NESTED_STYLE}
          className="flex-row items-center justify-between border px-3.5 py-2.5"
        >
          <View className="flex-row items-center gap-2">
            <Database size={14} color="#E6C280" />
            <Text className="font-mono text-[11px] font-bold uppercase text-white">
              Supported NIDS Dataset Catalog ({catalogQuery.data?.total ?? catalogItems.length})
            </Text>
          </View>
          <View className="flex-row items-center gap-1.5">
            <Text className="font-mono text-[11px]" style={{ color: "#B3B3B3" }}>
              {showCatalog ? "Hide Catalog" : "Browse Catalog"}
            </Text>
            {showCatalog ? (
              <ChevronUp size={14} color="#FFFFFF" />
            ) : (
              <ChevronDown size={14} color="#8A8A8A" />
            )}
          </View>
        </Pressable>

        {showCatalog ? (
          <View className="mt-2.5 flex-row flex-wrap gap-2">
            {catalogItems.map((ds) => {
              const badgeColor =
                ds.status === "trained"
                  ? "#E6C280"
                  : ds.status === "ready_to_train"
                    ? "#FFFFFF"
                    : "#8A8A8A";
              return (
                <View
                  key={ds.name}
                  style={{
                    ...SURFACE_NESTED_STYLE,
                    width: isWide ? "49%" : "100%",
                  }}
                  className="border p-3"
                >
                  <View className="flex-row items-center justify-between gap-2">
                    <Text className="text-[13px] font-bold text-white">
                      {ds.name}
                    </Text>
                    <Text
                      className="font-mono text-[10px] font-bold uppercase"
                      style={{ color: badgeColor }}
                    >
                      {ds.category} · {ds.status.replace(/_/g, " ")}
                    </Text>
                  </View>
                  <Text className="mt-1 text-[11px]" style={{ color: "#B3B3B3" }} numberOfLines={2}>
                    {ds.description}
                  </Text>
                  <Text className="mt-1 font-mono text-[10px]" style={{ color: "#E6C280" }}>
                    Covers: {ds.attacks}
                  </Text>
                </View>
              );
            })}
          </View>
        ) : null}
      </View>
    </View>
  );
}
