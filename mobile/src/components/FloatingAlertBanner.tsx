import React from 'react';
import { StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { FeedItem } from '../types';

interface Props {
  item: FeedItem | null;
  onInspect: (item: FeedItem) => void;
  onDismiss: () => void;
}

export const FloatingAlertBanner: React.FC<Props> = ({ item, onInspect, onDismiss }) => {
  if (!item || item.analysis.verdict === 'safe') return null;

  const isPhishing = item.analysis.verdict === 'phishing';

  return (
    <View style={[styles.banner, isPhishing ? styles.bannerDanger : styles.bannerWarn]}>
      <View style={styles.row}>
        <Text style={styles.pillText}>
          {isPhishing ? 'PHISHING ALERT' : 'SUSPICIOUS MESSAGE'} · {item.analysis.risk_score}/100
        </Text>
        <TouchableOpacity onPress={onDismiss}>
          <Text style={styles.dismissText}>Dismiss</Text>
        </TouchableOpacity>
      </View>

      <Text style={styles.senderLine}>
        {item.channel.toUpperCase()} from {item.sender}
      </Text>
      <Text style={styles.summaryText} numberOfLines={2}>
        {item.analysis.summary}
      </Text>

      <View style={styles.actions}>
        <TouchableOpacity style={styles.inspectBtn} onPress={() => onInspect(item)}>
          <Text style={styles.inspectBtnText}>Inspect Highlighted Tricks</Text>
        </TouchableOpacity>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  banner: {
    marginHorizontal: 16,
    marginTop: 8,
    marginBottom: 4,
    padding: 14,
    borderRadius: 14,
    shadowColor: '#000',
    shadowOffset: { width: 0, height: 4 },
    shadowOpacity: 0.18,
    shadowRadius: 8,
    elevation: 6,
  },
  bannerDanger: {
    backgroundColor: '#991B1B',
  },
  bannerWarn: {
    backgroundColor: '#B45309',
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  pillText: {
    color: '#FEF2F2',
    fontSize: 11,
    fontWeight: '800',
    letterSpacing: 0.6,
  },
  dismissText: {
    color: '#FECACA',
    fontSize: 12,
    fontWeight: '600',
  },
  senderLine: {
    color: '#FFFFFF',
    fontSize: 14,
    fontWeight: '700',
    marginTop: 4,
  },
  summaryText: {
    color: '#FEE2E2',
    fontSize: 13,
    marginTop: 2,
    lineHeight: 18,
  },
  actions: {
    marginTop: 10,
    flexDirection: 'row',
  },
  inspectBtn: {
    backgroundColor: '#FFFFFF',
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 8,
  },
  inspectBtnText: {
    color: '#7F1D1D',
    fontSize: 12,
    fontWeight: '700',
  },
});
