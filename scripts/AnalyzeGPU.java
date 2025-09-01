// Run all GPU-specific analysis scripts on the current program.
// @category AMDGPU

import ghidra.app.script.GhidraScript;

public class AnalyzeGPU extends GhidraScript {

    @Override
    public void run() throws Exception {
        println("=== AMD GPU Analysis Suite ===");
        println("");

        println("--- 1. Divergence Analysis ---");
        runScript("AnnotateDivergence.java");
        println("");

        println("--- 2. Cross-Lane / Wavefront Communication ---");
        runScript("AnnotateShuffles.java");
        println("");

        println("--- 3. Memory Access Patterns ---");
        runScript("AnalyzeMemoryPatterns.java");
        println("");

        println("--- 4. Matrix Operations ---");
        runScript("AnnotateTensorOps.java");
        println("");

        println("=== AMD GPU Analysis Complete ===");
    }
}
