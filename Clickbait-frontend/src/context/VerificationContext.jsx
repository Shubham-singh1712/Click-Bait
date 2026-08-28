import { createContext, useContext, useEffect, useState } from "react";
import { INITIAL_HISTORY_SEEDS, DEMO_CASES } from "../services/demoCases";

const VerificationContext = createContext();

export function VerificationProvider({ children }) {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [history, setHistory] = useState(() => {
    try {
      const stored = localStorage.getItem("clickbait_history");
      if (stored) {
        const parsed = JSON.parse(stored);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
      // Seed with initial realistic demo cases if fresh session
      return INITIAL_HISTORY_SEEDS;
    } catch {
      return INITIAL_HISTORY_SEEDS;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem("clickbait_history", JSON.stringify(history));
    } catch (e) {
      console.error("Failed to persist history to localStorage:", e);
    }
  }, [history]);

  const addHistory = (analysisResult) => {
    const newRecord = {
      ...analysisResult,
      id: analysisResult.case_id || `CB-${Date.now()}`,
      created_at_utc: analysisResult.created_at_utc || new Date().toISOString(),
    };

    setHistory((prev) => {
      // Avoid duplicate by case_id
      const filtered = prev.filter((item) => item.case_id !== newRecord.case_id);
      return [newRecord, ...filtered].slice(0, 40);
    });

    setResult(newRecord);
    return newRecord;
  };

  const getCaseById = (caseId) => {
    const foundInHistory = history.find(
      (item) => item.case_id === caseId || String(item.id) === String(caseId)
    );
    if (foundInHistory) return foundInHistory;

    // Fallback to static demo cases dictionary
    const matchDemo = Object.values(DEMO_CASES).find(
      (c) => c.case_id === caseId
    );
    return matchDemo || null;
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem("clickbait_history");
  };

  const resetToDemoSeeds = () => {
    setHistory(INITIAL_HISTORY_SEEDS);
  };

  return (
    <VerificationContext.Provider
      value={{
        result,
        setResult,
        loading,
        setLoading,
        history,
        addHistory,
        getCaseById,
        clearHistory,
        resetToDemoSeeds,
      }}
    >
      {children}
    </VerificationContext.Provider>
  );
}

export function useVerification() {
  const context = useContext(VerificationContext);
  if (!context) {
    throw new Error("useVerification must be used within a VerificationProvider");
  }
  return context;
}