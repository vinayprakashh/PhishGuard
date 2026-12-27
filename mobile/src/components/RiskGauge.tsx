import React from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { Verdict } from '../types';

interface Props {
  score: number;
  verdict: Verdict;
  attackType: string;
}

export const RiskGauge: React.FC<Props> = ({ score, verdict, attackType }) => {
  const palette =
    verdict === 'phishing'
      ? { bar: '#DC2626', bg: '#FEE2E2', text: '#991B1B', label: 'HIGH RISK · PHISHING' }
      : verdict === 'suspicious'
      ? { bar: '#D97706', bg: '#FEF3C7', text: '#92400E', label: 'CAUTION · SUSPICIOUS' }
      : { bar: '#16A34A', bg: '#DCFCE7', text: '#166534', label: 'LOW RISK · SAFE' };

  return (
    <View style={[styles.container, { backgroundColor: palette.bg }]}>
      <View style={styles.topRow}>
        <View>
          <Text style={[styles.verdictLabel, { color: palette.text }]}>{palette.label}</Text>
          <Text style={styles.attackType}>{attackType}</Text>
        </View>
        <View style={styles.scoreBox}>
          <Text style={[styles.scoreNum, { color: palette.bar }]}>{score}</Text>
          <Text style={styles.scoreDenom}>/100</Text>
        </View>
      </View>
      <View style={styles.track}>
        <View style={[styles.fill, { width: `${Math.max(4, score)}%`, backgroundColor: palette.bar }]} />
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  container: {
    borderRadius: 12,
    padding: 14,
    marginBottom: 12,
  },
  topRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 10,
  },
  verdictLabel: {
    fontSize: 12,
    fontWeight: '800',
    letterSpacing: 0.6,
  },
  attackType: {
    fontSize: 14,
    fontWeight: '700',
    color: '#0F172A',
    marginTop: 2,
  },
  scoreBox: {
    flexDirection: 'row',
    alignItems: 'baseline',
  },
  scoreNum: {
    fontSize: 28,
    fontWeight: '900',
  },
  scoreDenom: {
    fontSize: 13,
    fontWeight: '700',
    color: '#475569',
    marginLeft: 2,
  },
  track: {
    height: 8,
    borderRadius: 999,
    backgroundColor: 'rgba(255,255,255,0.7)',
    overflow: 'hidden',
  },
  fill: {
    height: '100%',
    borderRadius: 999,
  },
});
