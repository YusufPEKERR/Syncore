import type { Component } from "solid-js";
import { ArchitectureGrid } from "./components/ArchitectureGrid";
import { DownloadSection } from "./components/DownloadSection";
import { Footer } from "./components/Footer";
import { Hero } from "./components/Hero";
import { InteractiveSpec } from "./components/InteractiveSpec";
import { Navbar } from "./components/Navbar";
import { SecurityAudit } from "./components/SecurityAudit";

export const App: Component = () => {
  return (
    <div class="min-h-screen bg-[#000000] text-[#ECFDF5]">
      <Navbar />
      <main>
        <Hero />
        <ArchitectureGrid />
        <InteractiveSpec />
        <DownloadSection />
        <SecurityAudit />
      </main>
      <Footer />
    </div>
  );
};
