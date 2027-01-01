import React, { useState } from "react";
import {
  ActivityIndicator,
  Modal,
  Pressable,
  Text,
  TextInput,
  View,
} from "react-native";
import { Lock, LogIn, ShieldCheck, X } from "lucide-react-native";
import { SURFACE_MODAL_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";

interface AuthCardProps {
  title: string;
  subtitle: string;
  onDismiss?: () => void;
}

function AuthCard({ title, subtitle, onDismiss }: AuthCardProps) {
  const [usernameInput, setUsernameInput] = useState("admin");
  const [passwordInput, setPasswordInput] = useState("");
  const signIn = useNidsStore((s) => s.signIn);
  const authError = useNidsStore((s) => s.authError);
  const isAuthPending = useNidsStore((s) => s.isAuthPending);

  const handleSubmit = () => {
    if (!usernameInput.trim() || !passwordInput) return;
    void signIn(usernameInput.trim(), passwordInput);
  };

  return (
    <View
      style={SURFACE_MODAL_STYLE}
      className="w-full max-w-[440px] border p-6"
    >
      <View className="flex-row items-start justify-between gap-3">
        <View className="flex-row items-center gap-3">
          <View
            style={{
              borderColor: "rgba(230, 194, 128, 0.48)",
              backgroundColor: "rgba(230, 194, 128, 0.12)",
              borderRadius: 4,
            }}
            className="h-11 w-11 items-center justify-center border"
          >
            <ShieldCheck size={20} color="#E6C280" />
          </View>
          <View className="flex-1">
            <Text className="font-display text-[17px] font-bold tracking-tight text-white">
              {title}
            </Text>
            <Text className="mt-0.5 text-[12px]" style={{ color: "#8A8A8A" }}>
              {subtitle}
            </Text>
          </View>
        </View>
        {onDismiss ? (
          <Pressable
            onPress={onDismiss}
            accessibilityRole="button"
            accessibilityLabel="Close sign-in dialog"
            style={SURFACE_NESTED_STYLE}
            className="h-8 w-8 items-center justify-center border"
          >
            <X size={15} color="#B3B3B3" />
          </Pressable>
        ) : null}
      </View>

      <View className="mt-5 gap-3.5">
        <View>
          <Text
            className="mb-1.5 font-mono text-[10px] font-bold uppercase"
            style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
          >
            Username
          </Text>
          <TextInput
            value={usernameInput}
            onChangeText={setUsernameInput}
            autoCapitalize="none"
            autoCorrect={false}
            placeholder="admin"
            placeholderTextColor="#737373"
            style={SURFACE_NESTED_STYLE}
            className="border px-3.5 py-2.5 text-[13px] font-medium text-white"
          />
        </View>

        <View>
          <Text
            className="mb-1.5 font-mono text-[10px] font-bold uppercase"
            style={{ color: "#8A8A8A", letterSpacing: 1.1 }}
          >
            Password
          </Text>
          <TextInput
            value={passwordInput}
            onChangeText={setPasswordInput}
            secureTextEntry={true}
            autoCapitalize="none"
            autoCorrect={false}
            placeholder="Enter access password"
            placeholderTextColor="#737373"
            onSubmitEditing={handleSubmit}
            style={SURFACE_NESTED_STYLE}
            className="border px-3.5 py-2.5 text-[13px] font-medium text-white"
          />
        </View>

        {authError ? (
          <View
            style={{
              borderColor: "rgba(239, 68, 68, 0.52)",
              backgroundColor: "rgba(239, 68, 68, 0.14)",
              borderRadius: 4,
            }}
            className="border px-3.5 py-2.5"
          >
            <Text className="text-[12px] font-semibold" style={{ color: "#FCA5A5" }}>
              {authError}
            </Text>
          </View>
        ) : null}

        <Pressable
          onPress={handleSubmit}
          disabled={isAuthPending || !usernameInput.trim() || !passwordInput}
          accessibilityRole="button"
          accessibilityLabel="Sign in to NIDS Sentinel"
          className="mt-1 min-h-[42px] flex-row items-center justify-center gap-2 border px-4 py-2.5"
          style={{
            borderRadius: 4,
            borderColor: "#FFFFFF",
            backgroundColor: "#FFFFFF",
            opacity:
              isAuthPending || !usernameInput.trim() || !passwordInput ? 0.55 : 1,
          }}
        >
          {isAuthPending ? (
            <ActivityIndicator size="small" color="#050505" />
          ) : (
            <LogIn size={15} color="#050505" />
          )}
          <Text className="text-[13px] font-bold" style={{ color: "#050505" }}>
            {isAuthPending ? "Authenticating..." : "Sign In"}
          </Text>
        </Pressable>
      </View>

      <View
        className="mt-4 flex-row items-center gap-2 pt-3"
        style={{ borderTopWidth: 1, borderTopColor: "rgba(255,255,255,0.10)" }}
      >
        <Lock size={12} color="#8A8A8A" />
        <Text className="flex-1 text-[11px]" style={{ color: "#8A8A8A" }}>
          Signed bearer session protects capture controls, alert deletion, and dataset uploads.
        </Text>
      </View>
    </View>
  );
}

export function AuthGateOverlay() {
  return (
    <View
      style={{
        position: "absolute",
        top: 0,
        right: 0,
        bottom: 0,
        left: 0,
        zIndex: 9998,
        backgroundColor: "rgba(5, 5, 5, 0.94)",
        alignItems: "center",
        justifyContent: "center",
        padding: 20,
      }}
    >
      <AuthCard
        title="NIDS SENTINEL ACCESS"
        subtitle="Sign in with your SOC viewer or admin credentials."
      />
    </View>
  );
}

export function AuthLoginModal() {
  const showLoginModal = useNidsStore((s) => s.showLoginModal);
  const closeLoginModal = useNidsStore((s) => s.closeLoginModal);

  return (
    <Modal
      visible={showLoginModal}
      transparent={true}
      animationType="fade"
      onRequestClose={closeLoginModal}
    >
      <View
        style={{
          flex: 1,
          backgroundColor: "rgba(0, 0, 0, 0.84)",
          alignItems: "center",
          justifyContent: "center",
          padding: 20,
        }}
      >
        <AuthCard
          title="ELEVATE TO ADMIN"
          subtitle="Unlock capture switching, simulation controls, and alert management."
          onDismiss={closeLoginModal}
        />
      </View>
    </Modal>
  );
}
