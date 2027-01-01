import React, { Component, useMemo, useState } from "react";
import { LayoutChangeEvent, Pressable, Text, View } from "react-native";
import { LineChart } from "react-native-gifted-charts";
import { Activity, ChevronLeft, ChevronRight } from "lucide-react-native";
import { FluidSegmentedControl } from "@/components/FluidSegmentedControl";
import { formatBytesPerSec } from "@/lib/format";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { ThroughputPoint, TrafficStat } from "@/types/nids";

interface ThroughputChartProps {
  data: ThroughputPoint[];
  stats: TrafficStat | null;
}

class ChartErrorBoundary extends Component<
  { children: React.ReactNode; fallback: React.ReactNode },
  { hasError: boolean }
> {
  state = { hasError: false };
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }
    return this.props.children;
  }
}

export function ThroughputChart({ data, stats }: ThroughputChartProps) {
  const [containerWidth, setContainerWidth] = useState<number>(360);
  const [metricMode, setMetricMode] = useState<"packets" | "threats">("packets");
  const [windowSpan, setWindowSpan] = useState<10 | 20 | 30>(30);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);

  const handleLayout = (event: LayoutChangeEvent) => {
    const nextWidth = Math.round(event.nativeEvent.layout.width);
    if (nextWidth > 0 && Math.abs(nextWidth - containerWidth) > 4) {
      setContainerWidth(nextWidth);
    }
  };

  const visibleData = useMemo(() => data.slice(-windowSpan), [data, windowSpan]);

  const chartData = useMemo(() => {
    if (visibleData.length === 0) return [];
    const points =
      visibleData.length === 1
        ? [{ label: "", value: 0, threats: 0 }, ...visibleData]
        : visibleData;

    return points.map((pt, idx) => {
      const showLabel =
        idx === 0 ||
        idx === points.length - 1 ||
        idx % Math.max(1, Math.floor(points.length / 4)) === 0;
      const metricValue = metricMode === "threats" ? pt.threats : pt.value;
      return {
        value: metricValue,
        label: showLabel ? pt.label : "",
        dataPointColor:
          metricMode === "threats" || pt.threats > 0 ? "#EF4444" : "#FFFFFF",
      };
    });
  }, [metricMode, visibleData]);

  const peakVal = useMemo(() => {
    if (chartData.length === 0) return 20;
    const maxVal = Math.max(...chartData.map((d) => d.value));
    return Math.max(metricMode === "threats" ? 5 : 20, Math.ceil(maxVal * 1.25));
  }, [chartData, metricMode]);

  const activePointIndex = useMemo(() => {
    if (visibleData.length === 0) return null;
    if (selectedIndex === null) return visibleData.length - 1;
    return Math.min(Math.max(0, selectedIndex), visibleData.length - 1);
  }, [selectedIndex, visibleData.length]);

  const inspectedPoint =
    activePointIndex !== null ? visibleData[activePointIndex] : null;

  const innerChartWidth = Math.max(220, containerWidth - 84);
  const pointCount = Math.max(chartData.length, 2);
  const computedSpacing = Math.max(
    8,
    Math.floor((innerChartWidth - 32) / Math.max(1, pointCount - 1))
  );

  const lineColor = metricMode === "threats" ? "#EF4444" : "#FFFFFF";
  const startFill =
    metricMode === "threats"
      ? "rgba(239, 68, 68, 0.28)"
      : "rgba(255, 255, 255, 0.16)";
  const endFill =
    metricMode === "threats"
      ? "rgba(239, 68, 68, 0.02)"
      : "rgba(255, 255, 255, 0.01)";

  const fallbackBars = (
    <View
      style={SURFACE_NESTED_STYLE}
      className="h-[180px] flex-row items-end gap-1 border p-3"
    >
      {visibleData.map((pt, idx) => {
        const val = metricMode === "threats" ? pt.threats : pt.value;
        const pct = Math.max(8, Math.min(100, Math.round((val / peakVal) * 100)));
        const isPicked = activePointIndex === idx;
        return (
          <Pressable
            key={`${pt.label}-${idx}`}
            onPress={() => setSelectedIndex(idx)}
            accessibilityRole="button"
            accessibilityLabel={`Inspect telemetry interval ${pt.label || idx + 1}`}
            className="flex-1"
            style={{
              height: `${pct}%`,
              backgroundColor:
                pt.threats > 0 || metricMode === "threats" ? "#EF4444" : "#FFFFFF",
              opacity: isPicked ? 1 : 0.72,
              borderTopWidth: isPicked ? 2 : 0,
              borderTopColor: "#E6C280",
            }}
          />
        );
      })}
    </View>
  );

  return (
    <View
      onLayout={handleLayout}
      style={SURFACE_CARD_STYLE}
      className="soc-glass h-full justify-between border p-4"
    >
      <View className="mb-3 flex-row flex-wrap items-center justify-between gap-3">
        <View className="flex-row items-center gap-2.5">
          <View
            style={{
              borderColor: "rgba(255, 255, 255, 0.16)",
              backgroundColor: "rgba(255, 255, 255, 0.06)",
              borderRadius: 4,
            }}
            className="h-9 w-9 items-center justify-center border"
          >
            <Activity size={17} color="#FFFFFF" />
          </View>
          <View>
            <Text className="font-display text-[15px] font-bold text-white">
              Live Traffic Throughput
            </Text>
            <Text className="font-mono text-[11px]" style={{ color: "#8A8A8A" }}>
              {metricMode === "threats" ? "Threat detections" : "Packets/sec"} ·{" "}
              {visibleData.length}/{windowSpan} intervals
            </Text>
          </View>
        </View>

        <View className="flex-row flex-wrap items-center gap-2.5">
          <FluidSegmentedControl
            compact
            accessibilityLabel="Throughput chart metric"
            value={metricMode}
            onChange={setMetricMode}
            options={[
              { value: "packets", label: "Pkt/s" },
              { value: "threats", label: "Threats", tone: "crimson" },
            ]}
          />

          <FluidSegmentedControl
            compact
            mono
            accessibilityLabel="Throughput window span"
            value={String(windowSpan) as "10" | "20" | "30"}
            onChange={(v) => {
              setWindowSpan(Number(v) as 10 | 20 | 30);
              setSelectedIndex(null);
            }}
            options={[
              { value: "10", label: "10t" },
              { value: "20", label: "20t" },
              { value: "30", label: "30t" },
            ]}
          />

          <View className="flex-row items-center gap-4 pl-1">
            <View className="items-end">
              <Text
                className="font-mono text-[10px] font-semibold uppercase"
                style={{ color: "#8A8A8A", letterSpacing: 1 }}
              >
                Rate
              </Text>
              <Text
                className="font-mono text-[14px] font-bold text-white"
                style={{ fontVariant: ["tabular-nums"] }}
              >
                {Math.round(stats?.packets_per_sec ?? 0)} pkt/s
              </Text>
            </View>
            <View className="items-end">
              <Text
                className="font-mono text-[10px] font-semibold uppercase"
                style={{ color: "#8A8A8A", letterSpacing: 1 }}
              >
                Bandwidth
              </Text>
              <Text
                className="font-mono text-[14px] font-bold"
                style={{ color: "#E6C280", fontVariant: ["tabular-nums"] }}
              >
                {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
              </Text>
            </View>
          </View>
        </View>
      </View>

      {chartData.length === 0 ? (
        <View
          style={SURFACE_NESTED_STYLE}
          className="h-[180px] items-center justify-center border border-dashed px-4"
        >
          <Activity size={24} color="#8A8A8A" />
          <Text className="mt-2.5 text-[13px] font-semibold text-white">
            Awaiting Packet Telemetry
          </Text>
          <Text className="mt-1 text-center text-[12px]" style={{ color: "#8A8A8A" }}>
            Connect to the FastAPI stream with Live Capture active to plot real-time packet throughput.
          </Text>
        </View>
      ) : (
        <View className="gap-2.5">
          <View className="overflow-hidden pt-2 pb-6">
            <ChartErrorBoundary fallback={fallbackBars}>
              <LineChart
                data={chartData}
                width={innerChartWidth}
                height={176}
                maxValue={peakVal}
                noOfSections={4}
                areaChart
                curved
                isAnimated={false}
                spacing={computedSpacing}
                initialSpacing={12}
                endSpacing={12}
                color={lineColor}
                thickness={2.2}
                startFillColor={startFill}
                endFillColor={endFill}
                startOpacity={0.95}
                endOpacity={0.08}
                hideDataPoints={chartData.length > 18}
                dataPointsRadius={3.5}
                dataPointsColor={lineColor}
                rulesType="dashed"
                rulesColor="rgba(255,255,255,0.10)"
                dashWidth={3}
                dashGap={5}
                xAxisColor="rgba(255,255,255,0.18)"
                yAxisColor="rgba(255,255,255,0.18)"
                yAxisThickness={1}
                xAxisThickness={1}
                yAxisLabelWidth={44}
                xAxisLabelsHeight={26}
                xAxisLabelsVerticalShift={4}
                yAxisTextStyle={{
                  color: "#8A8A8A",
                  fontSize: 11,
                  fontWeight: "600",
                  fontFamily: "JetBrains Mono",
                }}
                xAxisLabelTextStyle={{
                  color: "#8A8A8A",
                  fontSize: 10,
                  width: 48,
                  textAlign: "center",
                  fontFamily: "JetBrains Mono",
                }}
                disableScroll
              />
            </ChartErrorBoundary>
          </View>

          {inspectedPoint ? (
            <View
              style={SURFACE_NESTED_STYLE}
              className="flex-row flex-wrap items-center justify-between gap-2 border px-3.5 py-2.5"
            >
              <View className="flex-row flex-wrap items-center gap-3">
                <Text
                  className="font-mono text-[10px] font-bold uppercase"
                  style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
                >
                  Interval
                </Text>
                <Text className="font-mono text-[12px] font-bold text-white">
                  {inspectedPoint.label || `Tick #${(activePointIndex ?? 0) + 1}`}
                </Text>
                <Text className="font-mono text-[12px] font-bold text-white">
                  {inspectedPoint.value} pkt/s
                </Text>
                <Text
                  className="font-mono text-[12px] font-bold"
                  style={{
                    color: inspectedPoint.threats > 0 ? "#FCA5A5" : "#E6C280",
                  }}
                >
                  {inspectedPoint.threats} threats
                </Text>
              </View>

              <View className="flex-row items-center gap-2">
                <Pressable
                  onPress={() =>
                    setSelectedIndex((prev) => {
                      const base = prev ?? visibleData.length - 1;
                      return Math.max(0, base - 1);
                    })
                  }
                  disabled={(activePointIndex ?? 0) <= 0}
                  accessibilityRole="button"
                  accessibilityLabel="Previous telemetry interval"
                  style={{
                    borderColor: SOC_COLORS.borderStrong,
                    opacity: (activePointIndex ?? 0) <= 0 ? 0.35 : 1,
                    borderRadius: 4,
                    backgroundColor: "#0C0C0C",
                  }}
                  className="min-h-[30px] min-w-[30px] items-center justify-center border p-1"
                >
                  <ChevronLeft size={15} color="#FFFFFF" />
                </Pressable>
                <Pressable
                  onPress={() =>
                    setSelectedIndex((prev) => {
                      const base = prev ?? visibleData.length - 1;
                      return Math.min(visibleData.length - 1, base + 1);
                    })
                  }
                  disabled={(activePointIndex ?? 0) >= visibleData.length - 1}
                  accessibilityRole="button"
                  accessibilityLabel="Next telemetry interval"
                  style={{
                    borderColor: SOC_COLORS.borderStrong,
                    opacity:
                      (activePointIndex ?? 0) >= visibleData.length - 1 ? 0.35 : 1,
                    borderRadius: 4,
                    backgroundColor: "#0C0C0C",
                  }}
                  className="min-h-[30px] min-w-[30px] items-center justify-center border p-1"
                >
                  <ChevronRight size={15} color="#FFFFFF" />
                </Pressable>
                {selectedIndex !== null ? (
                  <Pressable
                    onPress={() => setSelectedIndex(null)}
                    accessibilityRole="button"
                    accessibilityLabel="Jump to latest live interval"
                    style={{
                      borderColor: "#FFFFFF",
                      backgroundColor: "#FFFFFF",
                      borderRadius: 4,
                    }}
                    className="min-h-[30px] justify-center border px-3 py-1"
                  >
                    <Text className="font-mono text-[10px] font-bold" style={{ color: "#050505" }}>
                      LIVE
                    </Text>
                  </Pressable>
                ) : null}
              </View>
            </View>
          ) : null}
        </View>
      )}
    </View>
  );
}
